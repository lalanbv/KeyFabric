#![allow(unsafe_code)]

use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};

use super::sys::check_peer;
pub(super) use super::sys::connect_in;
use super::*;
use crate::exchange::{ExchangeError, TimedStream};

fn uid() -> u32 {
    // SAFETY: takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

pub(super) fn private_dir(path: &Path) {
    std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

pub(super) fn make_files_private(dir: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        set_mode(&entry.unwrap().path(), 0o600);
    }
}

pub(super) fn registry() -> (Scratch, PathBuf) {
    let base = Scratch::new();
    let run = base.join("keyfabric");
    for dir in [&run, &run.join("sock"), &run.join("registry")] {
        private_dir(dir);
    }
    (base, run.join("registry"))
}

fn socket(base: &Path, id: &Id16) -> PathBuf {
    base.join("keyfabric/sock")
        .join(format!("{}.sock", hex(id)))
}

fn listen(base: &Path, id: &Id16) -> UnixListener {
    let path = socket(base, id);
    let listener = UnixListener::bind(&path).unwrap();
    set_mode(&path, 0o600);
    listener
}

pub(super) fn accept_one(base: &Path, id: &Id16) -> UnixStream {
    listen(base, id).accept().unwrap().0
}

fn refused(base: &Path, id: &Id16) -> LocalError {
    connect_in(base, id, LONG).err().unwrap()
}

#[test]
fn a_private_socket_of_this_user_is_used() {
    let (base, _) = registry();
    let id = fresh_id();
    let listener = listen(&base, &id);
    let host = std::thread::spawn(move || answer(listener.accept().unwrap().0));
    exchange(connect_in(&base, &id, LONG).ok().unwrap());
    host.join().unwrap();
}

#[test]
fn nobody_listening_is_not_found() {
    let (base, _) = registry();
    let id = fresh_id();
    assert_eq!(refused(&base, &id), LocalError::NotFound);
    // What a host that crashed leaves behind.
    drop(listen(&base, &id));
    assert!(socket(&base, &id).exists());
    assert_eq!(refused(&base, &id), LocalError::NotFound);
}

#[test]
fn every_level_must_be_private() {
    let (base, _) = registry();
    let id = fresh_id();
    let _listener = listen(&base, &id);
    let run = base.join("keyfabric");
    for path in [
        base.to_path_buf(),
        run.clone(),
        run.join("sock"),
        socket(&base, &id),
    ] {
        for mode in [0o710, 0o704, 0o722] {
            set_mode(&path, mode);
            assert_eq!(refused(&base, &id), LocalError::NotPrivate, "{mode:o}");
        }
        set_mode(&path, 0o700);
        assert!(connect_in(&base, &id, LONG).is_ok());
    }
    set_mode(&run.join("registry"), 0o750);
    assert_eq!(sys::discover_in(&base), Err(LocalError::NotPrivate));
}

#[test]
fn links_are_not_followed() {
    let (real, _) = registry();
    let id = fresh_id();
    let _listener = listen(&real, &id);

    let parent = Scratch::new();
    let base = parent.join("link");
    symlink(&*real, &base).unwrap();
    assert_eq!(refused(&base, &id), LocalError::NotPrivate);
    assert_eq!(refused(&base.join(""), &id), LocalError::NotPrivate);

    let base = Scratch::new();
    let run = base.join("keyfabric");
    symlink(real.join("keyfabric"), &run).unwrap();
    assert_eq!(refused(&base, &id), LocalError::NotPrivate);
    assert_eq!(sys::discover_in(&base), Err(LocalError::NotPrivate));

    std::fs::remove_file(&run).unwrap();
    private_dir(&run);
    symlink(real.join("keyfabric/sock"), run.join("sock")).unwrap();
    symlink(real.join("keyfabric/registry"), run.join("registry")).unwrap();
    assert_eq!(refused(&base, &id), LocalError::NotPrivate);
    assert_eq!(sys::discover_in(&base), Err(LocalError::NotPrivate));

    std::fs::remove_file(run.join("sock")).unwrap();
    private_dir(&run.join("sock"));
    symlink(socket(&real, &id), socket(&base, &id)).unwrap();
    assert_eq!(refused(&base, &id), LocalError::NotPrivate);
}

#[test]
fn another_kind_of_file_is_not_an_endpoint() {
    let (base, _) = registry();
    let id = fresh_id();
    std::fs::write(socket(&base, &id), "").unwrap();
    set_mode(&socket(&base, &id), 0o600);
    assert_eq!(refused(&base, &id), LocalError::NotPrivate);
}

#[test]
fn the_listener_must_be_the_same_user() {
    let (base, _) = registry();
    let id = fresh_id();
    let _listener = listen(&base, &id);
    let stream = UnixStream::connect(socket(&base, &id)).unwrap();
    assert_eq!(check_peer(&stream, uid()), Ok(()));
    assert_eq!(check_peer(&stream, uid() ^ 1), Err(LocalError::WrongPeer));
}

#[test]
fn a_path_that_does_not_fit_is_refused() {
    let base = Path::new("/").join("x".repeat(60));
    assert_eq!(refused(&base, &fresh_id()), LocalError::PathTooLong);
}

#[test]
fn waiting_for_the_listen_queue_is_bounded() {
    let (base, _) = registry();
    let id = fresh_id();
    let listener = listen(&base, &id);
    // SAFETY: an open listening socket; listening again only changes the queue length.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    let mut waiting = Vec::new();
    let error = loop {
        let start = Instant::now();
        match connect_in(&base, &id, SHORT) {
            Ok(stream) => waiting.push(stream),
            Err(error) => {
                assert!(start.elapsed() >= SHORT / 2 && start.elapsed() < LONG);
                break error;
            }
        }
        assert!(waiting.len() < 16);
    };
    assert_eq!(error, LocalError::TimedOut);
}

#[test]
fn reads_and_writes_give_up_in_time() {
    let (base, _) = registry();
    let id = fresh_id();
    let listener = listen(&base, &id);
    let mut client = connect_in(&base, &id, LONG).ok().unwrap();
    let (mut server, _) = listener.accept().unwrap();

    let gave_up = |error: std::io::Error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )
    };
    let mut buf = [7; 4];
    assert!(gave_up(client.read_within(&mut buf, SHORT).unwrap_err()));
    server.write_all(b"late").unwrap();
    assert_eq!(client.read_within(&mut buf, LONG).unwrap(), 4);
    assert_eq!(&buf, b"late");

    let start = Instant::now();
    let stuck = loop {
        match client.write_within(&[0; 4096], SHORT) {
            Ok(_) => assert!(start.elapsed() < LONG),
            Err(error) => break error,
        }
    };
    assert!(gave_up(stuck));
}

#[test]
fn a_host_that_goes_away_ends_the_exchange_without_a_signal() {
    let (base, _) = registry();
    let id = fresh_id();
    let listener = listen(&base, &id);
    let mut conn = FrameConnection::new(connect_in(&base, &id, LONG).ok().unwrap());
    let host = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.read_exact(&mut [0; REQUEST.len()]).unwrap();
        listener
    });
    assert_eq!(
        conn.exchange(REQUEST, LONG).err(),
        Some(ExchangeError::Lost)
    );
    let listener = host.join().unwrap();

    // Rust programs ignore SIGPIPE, but a blocked signal is kept even when ignored.
    let mut client = connect_in(&base, &id, LONG).ok().unwrap();
    drop(listener.accept().unwrap());
    // SAFETY: the sets are initialised before use, and only this thread's mask changes.
    let pending = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        assert_eq!(
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()),
            0
        );
        let error = client.write_within(REQUEST, LONG).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert_eq!(libc::sigpending(&mut set), 0);
        libc::sigismember(&set, libc::SIGPIPE)
    };
    assert_eq!(pending, 0);
}

#[test]
fn unsafe_files_are_skipped() {
    let (base, registry) = registry();
    let path = |id: &Id16| registry.join(format!("{}.json", hex(id)));
    let [open, link, pipe, dir] = std::array::from_fn(|_| fresh_id());

    std::fs::write(path(&open), registry_json(&open)).unwrap();
    set_mode(&path(&open), 0o640);

    let elsewhere = base.join("elsewhere");
    std::fs::write(&elsewhere, registry_json(&link)).unwrap();
    set_mode(&elsewhere, 0o600);
    symlink(&elsewhere, path(&link)).unwrap();

    let name = std::ffi::CString::new(path(&pipe).to_str().unwrap()).unwrap();
    // SAFETY: the name is NUL-terminated.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    private_dir(&path(&dir));

    assert_eq!(sys::discover_in(&base), Ok(Discovery::default()));
    // The first one only failed because of its mode.
    set_mode(&path(&open), 0o600);
    assert_eq!(sys::discover_in(&base).unwrap().candidates.len(), 1);
}
