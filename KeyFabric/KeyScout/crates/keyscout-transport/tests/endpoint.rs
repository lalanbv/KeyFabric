//! Endpoint names against `04-protocol.md` §1, with a synthetic instance.

use keyscout_transport::{EndpointError, SUN_PATH_CAPACITY_LINUX, pipe_name, socket_path};
use keyscout_types::Id16;

const HEX: &str = "00010f10a0ff00000000000000000009";

fn instance() -> Id16 {
    Id16::from_bytes([0, 1, 15, 16, 160, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9])
}

fn path(run_dir: &[u8]) -> Result<Vec<u8>, EndpointError> {
    socket_path(run_dir, &instance(), SUN_PATH_CAPACITY_LINUX)
}

#[test]
fn names_use_32_lowercase_hex_digits() {
    assert_eq!(pipe_name(&instance()), format!(r"\\.\pipe\keyfabric-{HEX}"));
    let expected = format!("/run/user/1000/keyfabric/sock/{HEX}.sock");
    for dir in [
        &b"/run/user/1000/keyfabric"[..],
        b"/run/user/1000/keyfabric/",
    ] {
        assert_eq!(path(dir).unwrap(), expected.as_bytes());
    }
}

#[test]
fn sun_path_room_is_counted_in_raw_bytes_with_the_nul() {
    // "/sock/" + 32 + ".sock" is 43 bytes: 64 more make 107, and the NUL fills 108.
    let mut dir = vec![b'a'; 64];
    dir[0] = b'/';
    assert_eq!(path(&dir).unwrap().len(), 107);
    dir.push(b'a');
    assert_eq!(path(&dir), Err(EndpointError::PathTooLong));

    // 33 characters, but 65 bytes.
    let wide = format!("/{}", "é".repeat(32));
    assert_eq!(wide.len(), 65);
    assert_eq!(path(wide.as_bytes()), Err(EndpointError::PathTooLong));
}

#[test]
fn run_directory_must_be_absolute_and_free_of_nul() {
    for dir in [&b""[..], b"run/keyfabric", b"/run/key\0fabric"] {
        assert_eq!(path(dir), Err(EndpointError::BadRunDirectory));
    }
}
