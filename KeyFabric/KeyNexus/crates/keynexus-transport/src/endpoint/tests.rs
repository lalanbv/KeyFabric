use std::cell::Cell;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keynexus_host::wire::decode_registry_candidate_json;
use keynexus_types::EpochId;

use super::*;
use crate::stream::{ASK_AGAIN, TimedStream};

#[cfg(target_os = "linux")]
#[path = "tests/linux.rs"]
mod os;
#[cfg(windows)]
#[path = "tests/windows.rs"]
mod os;

const LONG: Duration = Duration::from_secs(20);
/// System waits may end a clock tick early, hence the halves below.
const SHORT: Duration = Duration::from_millis(80);

/// A synthetic instance no other test or run uses.
fn fresh_id() -> InstanceId {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let mut bytes = [0; 16];
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    bytes[..8].copy_from_slice(&(now.as_nanos() as u64).to_le_bytes());
    bytes[8..12].copy_from_slice(&std::process::id().to_le_bytes());
    bytes[12..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    InstanceId::from_bytes(bytes)
}

fn candidate(id: InstanceId) -> RegistryCandidate {
    RegistryCandidate {
        instance_id: id,
        epoch: EpochId::from_bytes([7; 16]),
        label: None,
    }
}

/// A temporary directory, removed with its contents.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("kf12h-{}", fresh_id().to_hex()));
        os::private_dir(&path);
        Self(path)
    }

    fn run(&self) -> RunDirectory {
        RunDirectory(sys::RunDirectory::open_in(self).unwrap())
    }

    fn registry_names(&self) -> Vec<String> {
        std::fs::read_dir(os::registry(self))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_run_directory_is_made_once_and_found_again() {
    let base = Scratch::new();
    let first = base.run();
    os::assert_levels_private(&base);
    // Another host of this user, at the same time.
    let second = base.run();
    let (a, b) = (fresh_id(), fresh_id());
    let published = (
        first.publish(&candidate(a)).unwrap(),
        second.publish(&candidate(b)).unwrap(),
    );
    assert_eq!(base.registry_names().len(), 2);
    drop(published);
    assert!(base.registry_names().is_empty());
}

#[test]
fn a_candidate_appears_whole_under_its_own_name() {
    let base = Scratch::new();
    let run = base.run();
    let id = fresh_id();
    let published = run.publish(&candidate(id)).unwrap();
    let name = format!("{}.json", id.to_hex());
    assert_eq!(base.registry_names(), [name.as_str()]);
    let path = os::registry(&base).join(&name);
    os::assert_file_private(&path);
    let json = std::fs::read(&path).unwrap();
    let read = decode_registry_candidate_json(&json, Some(&name)).unwrap();
    assert_eq!(read.instance_id, id);

    // The same instance a second time: refused, and the first file is untouched.
    assert_eq!(
        run.publish(&candidate(id)).err(),
        Some(EndpointError::AlreadyExists)
    );
    assert_eq!(base.registry_names(), [name.as_str()]);
    assert_eq!(std::fs::read(&path).unwrap(), json);

    // A controller is reading while the host withdraws.
    let mut reader = std::fs::File::open(&path).unwrap();
    published.withdraw().unwrap();
    assert!(base.registry_names().is_empty());
    let mut seen = Vec::new();
    reader.read_to_end(&mut seen).unwrap();
    assert_eq!(seen, json);

    drop(reader);
    drop(run.publish(&candidate(id)).unwrap());
    assert!(base.registry_names().is_empty());
}

#[test]
fn files_of_others_stay_where_they_are() {
    let base = Scratch::new();
    let run = base.run();
    let id = fresh_id();
    let path = os::registry(&base).join(format!("{}.json", id.to_hex()));
    for name in [path.clone(), path.with_extension("tmp")] {
        std::fs::write(&name, "someone else's").unwrap();
        assert_eq!(
            run.publish(&candidate(id)).err(),
            Some(EndpointError::AlreadyExists)
        );
        assert_eq!(std::fs::read(&name).unwrap(), b"someone else's");
        assert_eq!(base.registry_names().len(), 1);
        std::fs::remove_file(&name).unwrap();
    }

    // The file was replaced after publishing.
    let published = run.publish(&candidate(id)).unwrap();
    let moved = path.with_extension("moved");
    std::fs::rename(&path, &moved).unwrap();
    std::fs::write(&path, "someone else's").unwrap();
    drop(published);
    assert_eq!(std::fs::read(&path).unwrap(), b"someone else's");
}

#[test]
fn one_listener_owns_the_name_until_it_is_dropped() {
    let base = Scratch::new();
    let run = base.run();
    let id = fresh_id();
    let mut listener = Listener::bind(&run, &id).unwrap();
    assert_eq!(
        Listener::bind(&run, &id).err(),
        Some(EndpointError::AlreadyExists)
    );
    // The failed attempt left the first one working.
    os::assert_endpoint_private(&base, &id);
    // That connected and left, so the listener has to move on first.
    let _ = listener.accept(SHORT);
    drop(os::connect(&base, &id).unwrap());
    drop(listener);
    assert!(os::connect(&base, &id).is_err());
    drop(Listener::bind(&run, &id).unwrap());
}

#[test]
fn clients_are_served_while_others_are_connected_silent_or_gone() {
    let base = Scratch::new();
    let run = base.run();
    let id = fresh_id();
    let mut listener = Listener::bind(&run, &id).unwrap();
    let start = Instant::now();
    assert_eq!(listener.accept(SHORT).err(), Some(EndpointError::TimedOut));
    assert!(start.elapsed() >= SHORT / 2 && start.elapsed() < LONG / 2);

    // Gone before anyone looked.
    drop(os::connect(&base, &id).unwrap());
    // On Windows the listener only then offers a new instance; on Linux this returns it.
    let _ = listener.accept(SHORT);
    let mut open = Vec::new();
    for n in 0..6u8 {
        let mut client = os::connect(&base, &id).unwrap();
        client.write_all(&[n, n + 100]).unwrap();
        let mut stream = listener
            .accept(LONG)
            .unwrap()
            .verify(&Deadline::after(LONG))
            .unwrap();
        let mut first = [0];
        assert_eq!(stream.read_within(&mut first, LONG).unwrap(), 1);
        let mut second = [0];
        assert_eq!(stream.read_within(&mut second, LONG).unwrap(), 1);
        assert_eq!(
            [first[0], second[0]],
            [n, n + 100],
            "nothing lost or reordered"
        );
        assert_eq!(stream.write_within(&[n], LONG).unwrap(), 1);
        let mut answer = [0];
        client.read_exact(&mut answer).unwrap();
        assert_eq!(answer, [n]);
        open.push((client, stream));
    }
}

#[test]
fn reads_and_writes_give_up_in_time() {
    let base = Scratch::new();
    let id = fresh_id();
    let mut listener = Listener::bind(&base.run(), &id).unwrap();
    let mut client = os::connect(&base, &id).unwrap();
    client.write_all(b"x").unwrap();
    let mut stream = listener
        .accept(LONG)
        .unwrap()
        .verify(&Deadline::after(LONG))
        .unwrap();
    assert_eq!(stream.read_within(&mut [0], LONG).unwrap(), 1);
    let start = Instant::now();
    let error = stream.read_within(&mut [0], SHORT).unwrap_err();
    assert!(is_timeout(&error), "{error:?}");
    // Nobody reads, so the buffers fill up.
    let error = loop {
        match stream.write_within(&[0; 4096], SHORT) {
            Ok(_) => {}
            Err(error) => break error,
        }
    };
    assert!(is_timeout(&error), "{error:?}");
    assert!(start.elapsed() < LONG);
    drop(client);
    assert!(!matches!(stream.read_within(&mut [0], LONG), Ok(1..)));
}

/// A client that stops reading for a while. The write in progress outlasts the host's questions,
/// and nothing that may have left is sent again.
#[test]
fn a_write_in_progress_is_kept_while_the_host_is_asked() {
    const BIG: usize = 1 << 20;
    const EARLY: usize = 3_000;
    let base = Scratch::new();
    let id = fresh_id();
    let mut listener = Listener::bind(&base.run(), &id).unwrap();
    let mut client = os::connect(&base, &id).unwrap();
    client.write_all(b"x").unwrap();
    let mut stream = listener
        .accept(LONG)
        .unwrap()
        .verify(&Deadline::after(LONG))
        .unwrap();
    assert_eq!(stream.read_within(&mut [0], LONG).unwrap(), 1);
    let data: Vec<u8> = (0..BIG).map(|n| u8::try_from(n % 251).unwrap()).collect();
    let reader = std::thread::spawn(move || {
        let mut got = vec![0; BIG];
        client.read_exact(&mut got[..EARLY]).unwrap();
        std::thread::sleep(ASK_AGAIN * 3);
        client.read_exact(&mut got[EARLY..]).unwrap();
        let mut more = Vec::new();
        let _ = client.read_to_end(&mut more);
        (got, more.len())
    });
    let asked = Cell::new(0);
    let ask = || {
        asked.set(asked.get() + 1);
        Some(LONG)
    };
    let deadline = Deadline::asking(LONG, &ask);
    let mut rest = &data[..];
    while !rest.is_empty() {
        let len = stream.write_by(rest, &deadline).unwrap();
        rest = &rest[len..];
    }
    drop(stream);
    let (got, more) = reader.join().unwrap();
    assert!(got == data, "lost, repeated or reordered");
    assert_eq!(more, 0, "repeated");
    assert!(asked.get() >= 2, "asked {} times", asked.get());
}

/// A stopping host does not wait for a client that no longer reads until the time is up.
#[test]
fn a_write_the_host_no_longer_wants_ends_at_the_next_question() {
    let base = Scratch::new();
    let id = fresh_id();
    let mut listener = Listener::bind(&base.run(), &id).unwrap();
    let mut client = os::connect(&base, &id).unwrap();
    client.write_all(b"x").unwrap();
    let mut stream = listener
        .accept(LONG)
        .unwrap()
        .verify(&Deadline::after(LONG))
        .unwrap();
    assert_eq!(stream.read_within(&mut [0], LONG).unwrap(), 1);
    let asked = Cell::new(0);
    let ask = || {
        asked.set(asked.get() + 1);
        (asked.get() < 3).then_some(LONG)
    };
    let deadline = Deadline::asking(LONG, &ask);
    let start = Instant::now();
    let error = loop {
        if let Err(error) = stream.write_by(&[0; 64 * 1024], &deadline) {
            break error;
        }
    };
    assert!(is_timeout(&error), "{error:?}");
    assert_eq!(asked.get(), 3);
    assert!(start.elapsed() >= ASK_AGAIN * 2 && start.elapsed() < LONG / 2);
    drop(client);
}

/// <summary>对端不读时让重查回调展开。异常传出前，原写入必须已交还缓冲区。</summary>
#[cfg(windows)]
#[test]
fn a_panicking_host_drains_the_pending_pipe_write() {
    let base = Scratch::new();
    let id = fresh_id();
    let mut listener = Listener::bind(&base.run(), &id).unwrap();
    let mut client = os::connect(&base, &id).unwrap();
    client.write_all(b"x").unwrap();
    let mut stream = listener
        .accept(LONG)
        .unwrap()
        .verify(&Deadline::after(LONG))
        .unwrap();
    assert_eq!(stream.read_within(&mut [0], LONG).unwrap(), 1);
    let buf = [0; 64 * 1024];
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let ask = || std::panic::resume_unwind(Box::new("synthetic clock failure"));
        let deadline = Deadline::asking(LONG, &ask);
        // 管道可能立即收下第一块，继续写到真正需要重查的那次操作。
        loop {
            stream.write_by(&buf, &deadline).unwrap();
        }
    }));
    assert_eq!(
        failure.unwrap_err().downcast_ref(),
        Some(&"synthetic clock failure")
    );
    assert!(stream.transfer_finished());
    // 仅在合成管道中复用事件，检查下一次读取不会误收旧操作的完成通知。
    client.write_all(b"y").unwrap();
    let mut marker = [0];
    assert_eq!(stream.read_within(&mut marker, LONG).unwrap(), 1);
    assert_eq!(&marker, b"y");
    drop(client);
}

fn is_timeout(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    matches!(error.kind(), TimedOut | WouldBlock)
}
