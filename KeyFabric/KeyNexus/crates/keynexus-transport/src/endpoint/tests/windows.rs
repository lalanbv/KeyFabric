#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SE_KERNEL_OBJECT, SE_OBJECT_TYPE,
};
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_FLAG_BACKUP_SEMANTICS, PIPE_ACCESS_DUPLEX, SECURITY_ANONYMOUS,
    SECURITY_IDENTIFICATION,
};
use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};

use super::sys::{Descriptor, Identity, sid_text, wide};
use super::*;

fn me() -> Identity {
    Identity::current().ok().unwrap()
}

fn user() -> String {
    sid_text(&me().user)
}

fn create_dir(path: &Path, sddl: &str) {
    let access = Descriptor::parse(sddl).ok().unwrap();
    let path = wide(path.as_os_str());
    // SAFETY: the path is NUL-terminated and the attributes live through the call.
    let ok = unsafe { CreateDirectoryW(path.as_ptr(), &access.attributes()) };
    assert_ne!(ok, 0, "directory not created");
}

/// Passes read access for everyone on to whatever is made inside, as Local AppData may.
pub(super) fn private_dir(path: &Path) {
    create_dir(
        path,
        &format!("D:P(A;OICI;FA;;;{})(A;OICI;0x1200a9;;;WD)", user()),
    );
}

fn levels(base: &Path) -> [PathBuf; 4] {
    let fabric = base.join("KeyFabric");
    let run = fabric.join("run");
    let logon = run.join(sid_text(&me().logon));
    let registry = logon.join("registry");
    [fabric, run, logon, registry]
}

pub(super) fn registry(base: &Path) -> PathBuf {
    levels(base)[3].clone()
}

/// The access list as text.
fn access_list(object: &impl AsRawHandle, kind: SE_OBJECT_TYPE) -> String {
    let mut descriptor = null_mut();
    // SAFETY: an open handle and a writable output pointer.
    unsafe {
        let rc = GetSecurityInfo(
            object.as_raw_handle(),
            kind,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        );
        assert_eq!(rc, 0);
    }
    in_text(&Descriptor(descriptor))
}

/// The system's own spelling: well-known accounts have short names in it.
fn spelled(sddl: &str) -> String {
    in_text(&Descriptor::parse(sddl).ok().unwrap())
}

fn in_text(descriptor: &Descriptor) -> String {
    let mut text = null_mut();
    // SAFETY: a valid descriptor and a writable output pointer; the text is freed once.
    unsafe {
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            null_mut(),
        );
        assert_ne!(ok, 0);
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let sddl = String::from_utf16(std::slice::from_raw_parts(text, len)).unwrap();
        LocalFree(text.cast());
        sddl
    }
}

fn open_dir(path: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap()
}

/// This user, and nothing passed on from the parent.
pub(super) fn assert_levels_private(base: &Path) {
    for level in levels(base) {
        let sddl = access_list(&open_dir(&level), SE_FILE_OBJECT);
        let expected = spelled(&format!("D:P(A;OICI;FA;;;{})", user()));
        assert_eq!(sddl, expected, "{level:?}");
    }
}

pub(super) fn assert_file_private(path: &Path) {
    let sddl = access_list(&File::open(path).unwrap(), SE_FILE_OBJECT);
    // "AI", for automatically inherited, is only there on some systems.
    let sddl = sddl.replacen("D:AI", "D:", 1);
    assert_eq!(sddl, spelled(&format!("D:(A;ID;FA;;;{})", user())));
}

/// This logon session may read, write and add instances; nobody has any other right.
pub(super) fn assert_endpoint_private(base: &Path, id: &InstanceId) {
    let sddl = access_list(&connect(base, id).unwrap(), SE_KERNEL_OBJECT);
    let logon = sid_text(&me().logon);
    assert_eq!(sddl, spelled(&format!("D:P(A;;0x12019f;;;{logon})")));
}

/// Pipes do not live in the run directory.
pub(super) fn connect(_: &Path, id: &InstanceId) -> std::io::Result<File> {
    connect_with(id, SECURITY_IDENTIFICATION)
}

fn connect_with(id: &InstanceId, level: u32) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .security_qos_flags(level)
        .open(pipe_name(id))
}

#[test]
fn directories_that_others_can_enter_are_refused_and_not_repaired() {
    let private = format!("D:P(A;OICI;FA;;;{})", user());
    for (level, added, refused) in [
        // The two shared levels may be readable, not more.
        (0, "(A;;0x1200a9;;;WD)", false),
        (1, "(A;;0x1200a9;;;WD)", false),
        (0, "(A;;0x1301bf;;;WD)", true),
        (1, "(A;;0x1301bf;;;WD)", true),
        (2, "(A;;0x1200a9;;;WD)", true),
        (3, "(A;;0x1;;;WD)", true),
    ] {
        let base = Scratch::new();
        let sddl = format!("{private}{added}");
        for (at, path) in levels(&base)[..=level].iter().enumerate() {
            create_dir(path, if at == level { &sddl } else { &private });
        }
        let opened = sys::RunDirectory::open_in(&base).err();
        assert_eq!(
            opened,
            refused.then_some(EndpointError::NotPrivate),
            "{level} {added}"
        );
        let after = access_list(&open_dir(&levels(&base)[level]), SE_FILE_OBJECT);
        assert!(after.contains(";;;WD)"), "{after}");
    }
}

#[test]
fn a_junction_or_file_in_place_of_a_directory_is_refused() {
    for level in 0..4 {
        for junction in [true, false] {
            let (base, elsewhere) = (Scratch::new(), Scratch::new());
            let private = format!("D:P(A;OICI;FA;;;{})", user());
            let paths = levels(&base);
            for path in &paths[..level] {
                create_dir(path, &private);
            }
            if junction {
                let target = elsewhere.join("target");
                create_dir(&target, &private);
                let made = std::process::Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .args([&paths[level], &target])
                    .output()
                    .unwrap();
                assert!(made.status.success());
            } else {
                std::fs::write(&paths[level], "").unwrap();
            }
            assert!(
                sys::RunDirectory::open_in(&base).is_err(),
                "{level} {junction}"
            );
            if junction {
                assert_eq!(
                    std::fs::read_dir(elsewhere.join("target")).unwrap().count(),
                    0
                );
                // Remove the link itself before the cleanup walks the tree.
                std::fs::remove_dir(&paths[level]).unwrap();
            }
        }
    }
}

#[test]
fn the_directories_stay_in_place_while_they_are_in_use() {
    let base = Scratch::new();
    let run = base.run();
    for path in levels(&base) {
        assert!(std::fs::rename(&path, path.with_extension("moved")).is_err());
    }
    drop(run);
    let registry = registry(&base);
    std::fs::rename(&registry, registry.with_extension("moved")).unwrap();
}

#[test]
fn a_name_that_is_already_served_is_not_joined() {
    let base = Scratch::new();
    let id = fresh_id();
    let name = wide(pipe_name(&id).as_ref());
    // SAFETY: the name is NUL-terminated; no attributes means the default access list.
    let squatter = unsafe {
        let handle = CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE,
            255,
            0,
            0,
            0,
            std::ptr::null(),
        );
        assert_ne!(handle, INVALID_HANDLE_VALUE);
        File::from_raw_handle(handle)
    };
    assert_eq!(
        Listener::bind(&base.run(), &id).err(),
        Some(EndpointError::AlreadyExists)
    );
    drop(squatter);
}

#[test]
fn only_an_identified_client_of_this_user_and_session_gets_through() {
    let base = Scratch::new();
    let id = fresh_id();
    let mut listener = Listener::bind(&base.run(), &id).unwrap();

    // It says nothing, so nobody can tell who it is.
    let silent = connect(&base, &id).unwrap();
    let start = Instant::now();
    let incoming = listener.accept(LONG).unwrap();
    assert_eq!(
        incoming.verify(&Deadline::after(SHORT)).err(),
        Some(EndpointError::TimedOut)
    );
    assert!(start.elapsed() >= SHORT / 2);
    drop(silent);

    let mut anonymous = connect_with(&id, SECURITY_ANONYMOUS).unwrap();
    anonymous.write_all(b"x").unwrap();
    let incoming = listener.accept(LONG).unwrap();
    assert_eq!(
        incoming.verify(&Deadline::after(LONG)).err(),
        Some(EndpointError::WrongPeer)
    );

    let other = |sid: &[u8]| {
        let mut sid = sid.to_vec();
        *sid.last_mut().unwrap() ^= 1;
        sid
    };
    let me = me();
    for expected in [
        Identity {
            user: other(&me.user),
            ..me.clone()
        },
        Identity {
            logon: other(&me.logon),
            ..me.clone()
        },
    ] {
        let mut client = connect(&base, &id).unwrap();
        client.write_all(b"x").unwrap();
        let mut incoming = listener.accept(LONG).unwrap();
        incoming.0.me = expected;
        assert_eq!(
            incoming.verify(&Deadline::after(LONG)).err(),
            Some(EndpointError::WrongPeer)
        );
        // Refusing closes the connection.
        assert!(!matches!(client.read(&mut [0]), Ok(1..)));
    }
}

/// The thread that compares must not stay in the client's place.
#[test]
fn verifying_leaves_this_thread_as_it_was() {
    let base = Scratch::new();
    let id = fresh_id();
    let mut listener = Listener::bind(&base.run(), &id).unwrap();
    let mut client = connect(&base, &id).unwrap();
    client.write_all(b"x").unwrap();
    drop(
        listener
            .accept(LONG)
            .unwrap()
            .verify(&Deadline::after(LONG))
            .unwrap(),
    );
    // An identification-level token could not create anything.
    std::fs::write(base.join("after"), "").unwrap();
}

#[test]
fn the_base_directory_comes_from_the_system() {
    let dir = sys::base_dir().ok().unwrap();
    assert!(dir.is_absolute() && dir.is_dir());
    assert!(dir.as_os_str().encode_wide().all(|unit| unit != 0));
}
