use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keyscout_core::{GrantCapabilities, PairedGrant};
use keyscout_types::{Id16, ProfileId, Target};

use super::*;
use crate::exchange::{Deadline, FrameConnection};
use crate::identity::ClientIdentity;
use crate::open::{OpenError, secure};
use crate::tls::tests::HostIdentity;

#[cfg(target_os = "linux")]
#[path = "tests/linux.rs"]
mod host;
#[cfg(windows)]
#[path = "tests/windows.rs"]
mod host;

const LONG: Duration = Duration::from_secs(20);
const SHORT: Duration = Duration::from_millis(80);
const REQUEST: &[u8] = b"\0\0\0\x02{}";
const REPLY: &[u8] = b"\0\0\0\x09synthetic";

/// A synthetic instance no other test or run uses.
fn fresh_id() -> Id16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let mut bytes = [0; 16];
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    bytes[..8].copy_from_slice(&(now.as_nanos() as u64).to_le_bytes());
    bytes[8..12].copy_from_slice(&std::process::id().to_le_bytes());
    bytes[12..].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    Id16::from_bytes(bytes)
}

fn hex(id: &Id16) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn wire(id: &Id16) -> String {
    String::from_utf8(id.to_wire().to_vec()).unwrap()
}

fn registry_json(id: &Id16) -> String {
    let id = wire(id);
    format!(r#"{{"versions":[0],"instanceId":"{id}","epoch":"{id}"}}"#)
}

/// Padded with spaces inside the object, where they are allowed.
fn registry_json_of_len(id: &Id16, len: usize) -> String {
    let json = registry_json(id);
    format!("{{{}{}", " ".repeat(len - json.len()), &json[1..])
}

/// A temporary directory, removed with its contents.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("kf12-{}", hex(&fresh_id())));
        host::private_dir(&path);
        Self(path)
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

/// The host's half of one exchange.
fn answer(mut stream: impl Read + Write) {
    let mut request = [0; REQUEST.len()];
    stream.read_exact(&mut request).unwrap();
    assert_eq!(request, REQUEST);
    stream.write_all(REPLY).unwrap();
}

fn exchange(stream: sys::Stream) {
    let mut conn = FrameConnection::new(stream);
    assert_eq!(&*conn.exchange(REQUEST, LONG).unwrap(), REPLY);
}

/// Connects once the host has got as far as listening.
fn reach(base: &Path, id: &Id16) -> sys::Stream {
    let start = Instant::now();
    loop {
        match host::connect_in(base, id, LONG) {
            Ok(stream) => return stream,
            // Not listening yet, or not private yet.
            Err(LocalError::NotFound | LocalError::NotPrivate) if start.elapsed() < LONG => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("{error:?}"),
        }
    }
}

#[test]
fn candidates_are_listed_and_everything_else_is_ignored() {
    let (base, registry) = host::registry();
    assert_eq!(sys::discover_in(&base), Ok(Discovery::default()));

    let mut ids = [fresh_id(), fresh_id(), fresh_id()];
    for (id, len) in ids.iter().zip([0, 0, MAX_REGISTRY_BYTES]) {
        let json = registry_json_of_len(id, len.max(registry_json(id).len()));
        std::fs::write(registry.join(format!("{}.json", hex(id))), json).unwrap();
    }
    host::make_files_private(&registry);
    // Another instance's content, text that is no registry, too long, other names.
    let too_long = fresh_id();
    let [a, b, c] = [fresh_id(), fresh_id(), too_long].map(|id| hex(&id));
    // Valid apart from being one byte too long.
    let long = registry_json_of_len(&too_long, MAX_REGISTRY_BYTES + 1);
    for (name, text) in [
        (format!("{a}.json"), registry_json(&ids[0]).as_str()),
        (format!("{b}.json"), "{}"),
        (format!("{c}.json"), &long),
        (format!("{a}.tmp"), &registry_json(&ids[0])),
        (format!("{}.JSON", hex(&ids[0])), &registry_json(&ids[0])),
    ] {
        if !registry.join(&name).exists() {
            std::fs::write(registry.join(name), text).unwrap();
        }
    }
    host::make_files_private(&registry);

    ids.sort_unstable();
    let found = sys::discover_in(&base).unwrap();
    let listed: Vec<_> = found
        .candidates
        .iter()
        .map(|c| c.runtime.instance_id)
        .collect();
    assert_eq!(listed, ids);
    assert!(!found.partial);
}

#[test]
fn a_scan_stops_at_the_limit_and_says_so() {
    let (base, registry) = host::registry();
    for n in 0..MAX_SCANNED_ENTRIES {
        std::fs::write(registry.join(format!("{n}.tmp")), "").unwrap();
    }
    assert!(!sys::discover_in(&base).unwrap().partial);
    std::fs::write(registry.join("one-more.tmp"), "").unwrap();
    assert!(sys::discover_in(&base).unwrap().partial);
}

#[test]
fn a_missing_directory_is_an_empty_result() {
    let base = Scratch::new();
    assert_eq!(sys::discover_in(&base), Ok(Discovery::default()));
    assert_eq!(
        sys::discover_in(&base.join("absent")),
        Ok(Discovery::default())
    );
}

/// What importing an approval of `host` would give.
fn grant(id: Id16, host: &HostIdentity) -> PairedGrant {
    PairedGrant {
        target: Target {
            instance_id: id,
            epoch: fresh_id(),
            profile_id: ProfileId::new("prod.main").unwrap(),
            slot_id: fresh_id(),
            grant_id: fresh_id(),
        },
        capabilities: GrantCapabilities::default(),
        grant_ttl_ms: 60_000,
        server: host.pin(),
        binding: None,
    }
}

#[test]
fn a_paired_host_is_reached_over_the_real_endpoint() {
    let client = ClientIdentity::generate().unwrap();
    for paired in [true, false] {
        let (base, _) = host::registry();
        let id = fresh_id();
        let identity = HostIdentity::for_instance(&id);
        let grant = match paired {
            true => grant(id, &identity),
            // Another program of this user, at the same endpoint.
            false => grant(id, &HostIdentity::for_instance(&id)),
        };
        let (pin, dir) = (client.pin().clone(), base.to_path_buf());
        let served = std::thread::spawn(move || {
            let stream = host::accept_one(&dir, &id);
            crate::tls::tests::answer(stream, &identity, &pin, REQUEST, REPLY)
        });
        let opened = secure(reach(&base, &id), &grant, &client, &Deadline::after(LONG))
            .map(FrameConnection::new);
        if paired {
            let mut conn = opened.unwrap();
            assert_eq!(&*conn.exchange(REQUEST, LONG).unwrap(), REPLY);
        } else {
            assert_eq!(opened.err(), Some(OpenError::HostNotVerified));
        }
        assert_eq!(served.join().unwrap(), paired);
    }
}

const CHILD_INSTANCE: &str = "KEYSCOUT_TEST_CHILD_INSTANCE";
const CHILD_BASE: &str = "KEYSCOUT_TEST_CHILD_BASE";

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "the other process of a_host_in_another_process_is_reached"]
fn child_host() {
    let (Ok(id), Some(base)) = (std::env::var(CHILD_INSTANCE), std::env::var_os(CHILD_BASE)) else {
        return;
    };
    answer(host::accept_one(
        Path::new(&base),
        &Id16::parse_wire(&id).unwrap(),
    ));
}

#[test]
fn a_host_in_another_process_is_reached() {
    let (base, _) = host::registry();
    let id = fresh_id();
    let mut child = KillOnDrop(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "local::tests::child_host", "--ignored"])
            .env(CHILD_INSTANCE, wire(&id))
            .env(CHILD_BASE, &*base)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    exchange(reach(&base, &id));
    assert!(child.0.wait().unwrap().success());
}
