use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};

use super::*;

pub(super) fn private_dir(path: &Path) {
    std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

fn run_dir(base: &Path) -> PathBuf {
    base.join("keyfabric")
}

pub(super) fn registry(base: &Path) -> PathBuf {
    run_dir(base).join("registry")
}

fn socket(base: &Path, id: &InstanceId) -> PathBuf {
    run_dir(base)
        .join("sock")
        .join(format!("{}.sock", id.to_hex()))
}

pub(super) fn assert_levels_private(base: &Path) {
    let run = run_dir(base);
    for level in [run.clone(), run.join("sock"), run.join("registry")] {
        assert_eq!(mode(&level), 0o700, "{level:?}");
    }
}

pub(super) fn assert_file_private(path: &Path) {
    assert_eq!(mode(path), 0o600);
    // The temporary name is gone.
    assert_eq!(std::fs::metadata(path).unwrap().nlink(), 1);
}

pub(super) fn assert_endpoint_private(base: &Path, id: &InstanceId) {
    assert_eq!(mode(&socket(base, id)), 0o600);
}

pub(super) fn connect(base: &Path, id: &InstanceId) -> std::io::Result<UnixStream> {
    UnixStream::connect(socket(base, id))
}

#[test]
fn directories_that_others_can_enter_are_refused_and_not_repaired() {
    for level in ["", "keyfabric", "keyfabric/sock", "keyfabric/registry"] {
        for others in [0o710, 0o704, 0o722] {
            let base = Scratch::new();
            drop(base.run());
            let path = base.join(level);
            set_mode(&path, others);
            assert_eq!(
                sys::RunDirectory::open_in(&base).err(),
                Some(EndpointError::NotPrivate),
                "{level} {others:o}"
            );
            assert_eq!(mode(&path), others);
            set_mode(&path, 0o700);
            drop(base.run());
        }
    }
}

#[test]
fn a_link_or_file_in_place_of_a_directory_is_refused() {
    for level in ["keyfabric", "keyfabric/sock", "keyfabric/registry"] {
        for link in [true, false] {
            let (base, elsewhere) = (Scratch::new(), Scratch::new());
            drop(base.run());
            let path = base.join(level);
            std::fs::remove_dir_all(&path).unwrap();
            if link {
                symlink(&*elsewhere, &path).unwrap();
            } else {
                std::fs::write(&path, "").unwrap();
            }
            assert_eq!(
                sys::RunDirectory::open_in(&base).err(),
                Some(EndpointError::NotPrivate),
                "{level} {link}"
            );
            assert_eq!(std::fs::read_dir(&*elsewhere).unwrap().count(), 0);
        }
    }
    // The base itself, also with a slash that would make the system follow it.
    let (real, parent) = (Scratch::new(), Scratch::new());
    let link = parent.join("base");
    symlink(&*real, &link).unwrap();
    for path in [link.clone(), link.join("")] {
        assert!(sys::RunDirectory::open_in(&path).is_err());
    }
}

#[test]
fn a_socket_file_that_is_already_there_is_left_alone() {
    let base = Scratch::new();
    let run = base.run();
    let id = fresh_id();
    let path = socket(&base, &id);
    // What a host that crashed leaves behind.
    drop(UnixListener::bind(&path).unwrap());
    let before = std::fs::symlink_metadata(&path).unwrap().ino();
    assert_eq!(
        Listener::bind(&run, &id).err(),
        Some(EndpointError::AlreadyExists)
    );
    assert_eq!(std::fs::symlink_metadata(&path).unwrap().ino(), before);
    std::fs::remove_file(&path).unwrap();

    // Replaced while listening: only our own is removed on drop.
    let listener = Listener::bind(&run, &id).unwrap();
    std::fs::rename(&path, path.with_extension("moved")).unwrap();
    std::fs::write(&path, "someone else's").unwrap();
    drop(listener);
    assert_eq!(std::fs::read(&path).unwrap(), b"someone else's");
}

#[test]
fn the_longest_path_that_fits_is_used_and_one_more_byte_refused() {
    // sun_path holds 108 bytes, the last of which is the closing NUL.
    let tail = "/keyfabric/sock/".len() + 32 + ".sock".len();
    for (len, fits) in [(107, true), (108, false)] {
        let outer = Scratch::new();
        let room = len - tail - outer.as_os_str().len() - 1;
        let base = outer.join("b".repeat(room));
        private_dir(&base);
        let run = RunDirectory(sys::RunDirectory::open_in(&base).unwrap());
        let id = fresh_id();
        assert_eq!(socket(&base, &id).as_os_str().as_bytes().len(), len);
        let bound = Listener::bind(&run, &id);
        if fits {
            drop(bound.unwrap());
        } else {
            assert_eq!(bound.err(), Some(EndpointError::PathTooLong));
            assert!(!socket(&base, &id).exists());
        }
    }
}

#[test]
fn only_this_user_gets_through() {
    let base = Scratch::new();
    let id = fresh_id();
    let mut listener = Listener::bind(&base.run(), &id).unwrap();
    for other in [true, false] {
        let mut client = connect(&base, &id).unwrap();
        let mut incoming = listener.accept(LONG).unwrap();
        if other {
            incoming.0.uid ^= 1;
        }
        // Without waiting for anything from the client.
        let verified = incoming.verify(&Deadline::after(SHORT));
        assert_eq!(
            verified.as_ref().err(),
            other.then_some(&EndpointError::WrongPeer)
        );
        drop(verified);
        assert!(!matches!(client.read(&mut [0]), Ok(1..)));
    }
}
