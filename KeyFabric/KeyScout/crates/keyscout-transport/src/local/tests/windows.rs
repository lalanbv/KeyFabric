#![allow(unsafe_code)]

use std::io::ErrorKind;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr::null;

use windows_sys::Win32::Foundation::{
    ERROR_PIPE_CONNECTED, GetLastError, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, SECURITY_ATTRIBUTES, SecurityIdentification, TOKEN_QUERY,
    TokenImpersonationLevel,
};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use super::sys::{Identity, connect_as, open_dir, sid_text};
use super::*;
use crate::exchange::{ExchangeError, TimedStream};
use crate::pipe_name;

fn me() -> Identity {
    Identity::current().ok().unwrap()
}

fn user() -> String {
    sid_text(&me().user)
}

/// The access list the host is expected to set: this logon session only.
fn logon_only() -> String {
    format!("D:P(A;;GA;;;{})", sid_text(&me().logon))
}

/// Calls `create` with a security descriptor built from `sddl`, or with none.
fn with_sddl<R>(sddl: Option<&str>, create: impl FnOnce(*const SECURITY_ATTRIBUTES) -> R) -> R {
    let Some(sddl) = sddl else {
        return create(null());
    };
    let wide: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
    let mut sd = std::ptr::null_mut();
    // SAFETY: the text is NUL-terminated and the output pointer is writable.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "bad SDDL");
    let result = create(&SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    });
    // SAFETY: allocated above and no longer used.
    unsafe { LocalFree(sd) };
    result
}

/// The server end of one pipe instance.
struct Server(File);

impl Server {
    fn new(id: &Id16, sddl: Option<&str>) -> Self {
        let name: Vec<u16> = pipe_name(id).encode_utf16().chain([0]).collect();
        // SAFETY: the name is NUL-terminated and the attributes live through the call.
        let handle = with_sddl(sddl, |attributes| unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                attributes,
            )
        });
        assert_ne!(handle, INVALID_HANDLE_VALUE, "pipe not created");
        // SAFETY: the handle was just opened and has no other owner.
        Self(unsafe { File::from_raw_handle(handle) })
    }

    fn accept(&self) {
        // SAFETY: an open synchronous pipe handle.
        unsafe {
            assert!(
                ConnectNamedPipe(self.0.as_raw_handle(), std::ptr::null_mut()) != 0
                    || GetLastError() == ERROR_PIPE_CONNECTED
            );
        }
    }
}

pub(super) fn accept_one(_: &Path, id: &Id16) -> File {
    let server = Server::new(id, Some(&logon_only()));
    server.accept();
    server.0
}

/// Pipes do not live in the run directory.
pub(super) fn connect_in(_: &Path, id: &Id16, limit: Duration) -> Result<sys::Stream, LocalError> {
    sys::connect(id, limit)
}

fn create_dir(path: &Path, sddl: &str) {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: the path is NUL-terminated and the attributes live through the call.
    let ok = with_sddl(Some(sddl), |sa| unsafe {
        CreateDirectoryW(wide.as_ptr(), sa)
    });
    assert_ne!(ok, 0, "directory not created");
}

fn private_sddl() -> String {
    format!("D:P(A;OICI;FA;;;{})", user())
}

pub(super) fn private_dir(path: &Path) {
    create_dir(path, &private_sddl());
}

/// New files inherit the registry directory's access list.
pub(super) fn make_files_private(_: &Path) {}

fn levels() -> [String; 4] {
    let logon = sid_text(&me().logon);
    ["KeyFabric".into(), "run".into(), logon, "registry".into()]
}

/// The tree with `sddl` at `level` and private access lists elsewhere.
fn tree(level: usize, sddl: &str) -> (Scratch, PathBuf) {
    let base = Scratch::new();
    let private = private_sddl();
    let mut path = base.to_path_buf();
    for (at, name) in levels().iter().enumerate() {
        path.push(name);
        create_dir(&path, if at == level { sddl } else { &private });
    }
    (base, path)
}

pub(super) fn registry() -> (Scratch, PathBuf) {
    tree(usize::MAX, "")
}

#[test]
fn a_private_pipe_of_this_logon_session_is_used() {
    let sid = |sid: &str| format!("(A;;GA;;;{sid})");
    let wider = logon_only() + &sid(&user()) + &sid("SY") + &sid("BA");
    for sddl in [logon_only(), wider.replace("D:P", "D:P(D;;GA;;;AN)")] {
        let id = fresh_id();
        let server = Server::new(&id, Some(&sddl));
        let host = std::thread::spawn(move || {
            server.accept();
            answer(&server.0);
        });
        exchange(sys::connect(&id, LONG).ok().unwrap());
        host.join().unwrap();
    }
}

#[test]
fn a_pipe_open_to_others_is_refused() {
    let logon = logon_only();
    for sddl in [
        None,
        Some(format!("{logon}(A;;GR;;;WD)")),
        Some(format!("{logon}(A;;0x1;;;IU)")),
        Some(format!("{logon}(A;;0x4;;;AU)")),
        // A conditional entry, whose condition is not evaluated here.
        Some(format!(
            "{logon}(XA;;GR;;;{};(Member_of {{SID(BA)}}))",
            user()
        )),
        // No access list at all.
        Some("D:NO_ACCESS_CONTROL".into()),
        // Not for this session: opening it already fails.
        Some("D:P(A;;GA;;;SY)".into()),
    ] {
        let id = fresh_id();
        let _server = Server::new(&id, sddl.as_deref());
        assert_eq!(
            sys::connect(&id, LONG).err(),
            Some(LocalError::NotPrivate),
            "{sddl:?}"
        );
    }
}

#[test]
fn a_pipe_of_another_user_or_logon_session_is_refused() {
    let open_to_user = format!("D:P(A;;GA;;;{})", user());
    let other = |sid: &[u8]| {
        let mut sid = sid.to_vec();
        *sid.last_mut().unwrap() ^= 1;
        sid
    };
    let me = me();
    let other_session = Identity {
        logon: other(&me.logon),
        ..me.clone()
    };
    let other_user = Identity {
        user: other(&me.user),
        ..me
    };
    let id = fresh_id();
    let _server = Server::new(&id, Some(&open_to_user));
    assert_eq!(
        connect_as(&other_session, &id, LONG).err(),
        Some(LocalError::WrongPeer)
    );
    let id = fresh_id();
    let _server = Server::new(&id, Some(&open_to_user));
    assert_eq!(
        connect_as(&other_user, &id, LONG).err(),
        Some(LocalError::NotPrivate)
    );
}

#[test]
fn the_server_can_identify_but_not_impersonate_the_client() {
    let id = fresh_id();
    let server = Server::new(&id, Some(&logon_only()));
    let mut client = sys::connect(&id, LONG).ok().unwrap();
    server.accept();
    assert_eq!(client.write_within(b"x", LONG).unwrap(), 1);
    (&server.0).read_exact(&mut [0]).unwrap();

    let mut level = -1i32;
    // SAFETY: valid handles and output pointers; the thread returns to itself before asserting.
    let ok = unsafe {
        let mut token = std::ptr::null_mut();
        let mut len = 0;
        let ok = ImpersonateNamedPipeClient(server.0.as_raw_handle()) != 0
            && OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0;
        assert_ne!(RevertToSelf(), 0);
        ok && GetTokenInformation(
            File::from_raw_handle(token).as_raw_handle(),
            TokenImpersonationLevel,
            (&raw mut level).cast(),
            4,
            &mut len,
        ) != 0
    };
    assert!(ok);
    assert_eq!(level, SecurityIdentification);
}

#[test]
fn waiting_for_a_free_instance_is_bounded() {
    let id = fresh_id();
    assert_eq!(
        sys::connect(&id, LONG).err(),
        Some(LocalError::NotFound),
        "a missing pipe is not waited for"
    );
    let server = Server::new(&id, Some(&logon_only()));
    let _first = sys::connect(&id, LONG).ok().unwrap();
    let start = Instant::now();
    assert_eq!(sys::connect(&id, SHORT).err(), Some(LocalError::TimedOut));
    assert!(start.elapsed() >= SHORT / 2 && start.elapsed() < LONG);

    let host = std::thread::spawn(move || {
        std::thread::sleep(SHORT);
        // SAFETY: an open pipe handle.
        assert_ne!(unsafe { DisconnectNamedPipe(server.0.as_raw_handle()) }, 0);
        server.accept();
        answer(&server.0);
    });
    exchange(sys::connect(&id, LONG).ok().unwrap());
    host.join().unwrap();
}

#[test]
fn reads_and_writes_give_up_in_time() {
    let id = fresh_id();
    let server = Server::new(&id, Some(&logon_only()));
    let mut client = sys::connect(&id, LONG).ok().unwrap();
    server.accept();

    let mut buf = [7; 4];
    let error = client.read_within(&mut buf, SHORT).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    assert_eq!(buf, [7; 4]);
    // The cancelled read took nothing with it.
    (&server.0).write_all(b"late").unwrap();
    assert_eq!(client.read_within(&mut buf, LONG).unwrap(), 4);
    assert_eq!(&buf, b"late");

    let start = Instant::now();
    let stuck = loop {
        match client.write_within(&[0; 4096], SHORT) {
            Ok(_) => assert!(start.elapsed() < LONG),
            Err(error) => break error,
        }
    };
    assert_eq!(stuck.kind(), ErrorKind::TimedOut);
}

#[test]
fn a_host_that_goes_away_ends_the_exchange() {
    let id = fresh_id();
    let server = Server::new(&id, Some(&logon_only()));
    let mut conn = FrameConnection::new(sys::connect(&id, LONG).ok().unwrap());
    server.accept();
    let host = std::thread::spawn(move || {
        (&server.0).read_exact(&mut [0; REQUEST.len()]).unwrap();
    });
    assert_eq!(
        conn.exchange(REQUEST, LONG).err(),
        Some(ExchangeError::Lost)
    );
    host.join().unwrap();
}

#[test]
fn each_directory_level_must_be_protected() {
    let private = private_sddl();
    let everyone_reads = format!("{private}(A;OICI;0x1200a9;;;WD)");
    let everyone_lists = format!("{private}(A;OICI;0x1;;;WD)");
    let everyone_adds = format!("{private}(A;OICI;0x2;;;WD)");
    let everyone_deletes = format!("{private}(A;OICI;0x10000;;;WD)");
    for level in 0..4 {
        let expected = if level < 2 {
            Ok(Discovery::default())
        } else {
            Err(LocalError::NotPrivate)
        };
        for sddl in [&everyone_reads, &everyone_lists] {
            let (base, _) = tree(level, sddl);
            assert_eq!(sys::discover_in(&base), expected, "level {level}");
        }

        for sddl in [&everyone_adds, &everyone_deletes] {
            let (base, _) = tree(level, sddl);
            assert_eq!(
                sys::discover_in(&base),
                Err(LocalError::NotPrivate),
                "level {level}"
            );
        }

        // Rights that only pass on to children do not open this level itself.
        let (base, _) = tree(level, &format!("{private}(A;OICIIO;FA;;;WD)"));
        assert_eq!(
            sys::discover_in(&base),
            Ok(Discovery::default()),
            "level {level}"
        );
    }
}

#[test]
fn a_junction_is_refused_at_every_level() {
    for level in 0..4 {
        let (real, _) = registry();
        let base = Scratch::new();
        let mut link = base.to_path_buf();
        let mut target = real.to_path_buf();
        for (at, name) in levels().iter().enumerate().take(level + 1) {
            link.push(name);
            target.push(name);
            if at < level {
                private_dir(&link);
            }
        }
        let made = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([&link, &target])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(sys::discover_in(&real), Ok(Discovery::default()));
        assert_eq!(
            sys::discover_in(&base),
            Err(LocalError::NotPrivate),
            "level {level}"
        );
    }
}

#[test]
fn a_file_is_not_taken_for_a_directory() {
    let (base, registry) = registry();
    std::fs::remove_dir(&registry).unwrap();
    std::fs::write(&registry, "").unwrap();
    assert_eq!(sys::discover_in(&base), Err(LocalError::NotPrivate));
}

#[test]
fn unsafe_files_are_skipped() {
    // Files inherit an entry for Everyone that does not apply to the directory itself.
    let (base, registry) = tree(3, &format!("{}(A;OIIO;FR;;;WD)", private_sddl()));
    let id = fresh_id();
    let path = registry.join(format!("{}.json", hex(&id)));
    std::fs::write(&path, registry_json(&id)).unwrap();
    private_dir(&registry.join(format!("{}.json", hex(&fresh_id()))));
    assert_eq!(sys::discover_in(&base), Ok(Discovery::default()));
}

#[test]
fn a_checked_directory_stays_in_place() {
    let (_base, registry) = registry();
    let moved = registry.with_extension("moved");
    let held = open_dir(&registry, &me(), 0).ok().unwrap();
    assert!(std::fs::rename(&registry, &moved).is_err());
    assert!(std::fs::remove_dir(&registry).is_err());
    // The host can still publish into it.
    std::fs::write(registry.join("a.tmp"), "").unwrap();
    std::fs::rename(registry.join("a.tmp"), registry.join("a.json")).unwrap();
    drop(held);
    std::fs::rename(&registry, &moved).unwrap();
}

#[test]
fn the_base_directory_comes_from_the_system() {
    assert!(sys::base_dir().unwrap().is_dir());
}
