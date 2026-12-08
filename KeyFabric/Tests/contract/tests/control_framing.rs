#![forbid(unsafe_code)]

use std::io::{self, Cursor, Read};

use keyfabric_contract_check::{MAX_BODY_BYTES, Rejection, evaluate};

// Model the frame reader above a byte stream. TLS, the connection's remaining
// read deadline and request scheduling are supplied by the future transport.
fn read_request(input: &mut impl Read) -> Result<Vec<u8>, Rejection> {
    let mut prefix = [0; 4];
    input
        .read_exact(&mut prefix)
        .map_err(|_| Rejection::BadRequest)?;
    let length = u32::from_be_bytes(prefix);
    if length > MAX_BODY_BYTES {
        return Err(Rejection::LimitExceeded);
    }
    if length == 0 {
        return Err(Rejection::BadRequest);
    }

    let mut body = vec![0; length as usize];
    input
        .read_exact(&mut body)
        .map_err(|_| Rejection::BadRequest)?;
    evaluate(&prefix, &body)?;
    Ok(body)
}

fn frame(id: u8, method: &str) -> Vec<u8> {
    let body = format!(
        r#"{{"id":"{id}","method":"{method}","instanceId":"AAAAAAAAAAAAAAAAAAAAAA","epoch":"AAAAAAAAAAAAAAAAAAAAAQ","profileId":"work","slotId":"AAAAAAAAAAAAAAAAAAAAAg","grantId":"AAAAAAAAAAAAAAAAAAAAAw","params":{{}}}}"#
    );
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(body.as_bytes());
    frame
}

struct Fragmented<'a>(Cursor<&'a [u8]>);

impl Read for Fragmented<'_> {
    fn read(&mut self, destination: &mut [u8]) -> io::Result<usize> {
        let max_chunk = destination.len().min(1);
        self.0.read(&mut destination[..max_chunk])
    }
}

#[test]
fn prefix_and_body_can_arrive_one_byte_at_a_time() {
    let request = frame(1, "BindTarget");
    let mut input = Fragmented(Cursor::new(request.as_slice()));
    assert_eq!(read_request(&mut input).unwrap(), request[4..]);
    assert_eq!(input.0.position(), request.len() as u64);
}

#[test]
fn coalesced_requests_keep_the_second_frame_until_the_next_read() {
    let first = frame(1, "BindTarget");
    let second = frame(2, "GetSlot");
    let mut input = Cursor::new([first.as_slice(), second.as_slice()].concat());
    assert_eq!(read_request(&mut input).unwrap(), first[4..]);
    assert_eq!(input.position(), first.len() as u64);
    assert_eq!(read_request(&mut input).unwrap(), second[4..]);
}

#[test]
fn invalid_length_is_rejected_before_any_body_is_read() {
    for (length, rejection) in [
        (0_u32, Rejection::BadRequest),
        (MAX_BODY_BYTES + 1, Rejection::LimitExceeded),
    ] {
        let mut input = Cursor::new([length.to_be_bytes().as_slice(), b"{}"].concat());
        assert_eq!(read_request(&mut input), Err(rejection));
        assert_eq!(input.position(), 4);
    }
}

#[test]
fn truncated_prefix_or_body_cannot_produce_a_complete_request() {
    let request = frame(1, "BindTarget");
    for length in [0, 1, 3, 4, request.len() - 1] {
        let mut input = Cursor::new(&request[..length]);
        assert_eq!(read_request(&mut input), Err(Rejection::BadRequest));
    }
}
