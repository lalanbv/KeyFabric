//! Framing and failure rules of one exchange, on a scripted stream. Synthetic bytes only.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::Rc;
use std::time::Duration;

use keyscout_transport::{ExchangeError, FrameConnection, TimedStream};

const LONG: Duration = Duration::from_secs(30);

enum Step {
    Bytes(Vec<u8>),
    Fail(ErrorKind),
    Sleep(Duration),
    /// Returns its bytes only after the delay.
    Late(Duration, Vec<u8>),
    /// Claims more bytes than the buffer holds.
    Lie,
    Panic,
}

#[derive(Default)]
struct Log {
    sent: Vec<u8>,
    /// Bytes of the script handed out so far.
    read: usize,
    flushes: usize,
    dropped: bool,
    timeouts: Vec<Duration>,
}

struct Scripted {
    steps: VecDeque<Step>,
    write_chunk: usize,
    write_faults: VecDeque<ErrorKind>,
    flush_fault: Option<ErrorKind>,
    log: Rc<RefCell<Log>>,
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.log.borrow_mut().dropped = true;
    }
}

impl TimedStream for Scripted {
    fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.log.borrow_mut().timeouts.push(timeout);
        match self.steps.pop_front() {
            None => Ok(0),
            Some(Step::Bytes(mut bytes)) => {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                let rest = bytes.split_off(n);
                if !rest.is_empty() {
                    self.steps.push_front(Step::Bytes(rest));
                }
                self.log.borrow_mut().read += n;
                Ok(n)
            }
            Some(Step::Fail(kind)) => Err(kind.into()),
            Some(Step::Sleep(time)) => {
                std::thread::sleep(time);
                Err(ErrorKind::Interrupted.into())
            }
            Some(Step::Late(delay, bytes)) => {
                std::thread::sleep(delay);
                self.steps.push_front(Step::Bytes(bytes));
                self.read_within(buf, timeout)
            }
            Some(Step::Lie) => Ok(buf.len() + 1),
            Some(Step::Panic) => panic!("synthetic stream panic"),
        }
    }

    fn write_within(&mut self, buf: &[u8], _: Duration) -> io::Result<usize> {
        if let Some(kind) = self.write_faults.pop_front() {
            return Err(kind.into());
        }
        let n = buf.len().min(self.write_chunk);
        self.log.borrow_mut().sent.extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush_within(&mut self, _: Duration) -> io::Result<()> {
        if let Some(kind) = self.flush_fault.take() {
            return Err(kind.into());
        }
        self.log.borrow_mut().flushes += 1;
        Ok(())
    }
}

type Conn = FrameConnection<Scripted>;

fn scripted(steps: Vec<Step>) -> (Scripted, Rc<RefCell<Log>>) {
    let log = Rc::new(RefCell::new(Log::default()));
    let stream = Scripted {
        steps: steps.into(),
        write_chunk: usize::MAX,
        write_faults: VecDeque::new(),
        flush_fault: None,
        log: Rc::clone(&log),
    };
    (stream, log)
}

fn connection(steps: Vec<Step>) -> (Conn, Rc<RefCell<Log>>) {
    let (stream, log) = scripted(steps);
    (FrameConnection::new(stream), log)
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
    out.extend_from_slice(body);
    out
}

fn result(conn: &mut Conn, timeout: Duration) -> Result<Vec<u8>, ExchangeError> {
    conn.exchange(&frame(b"{}"), timeout).map(|r| r.to_vec())
}

/// The failure closes the connection and drops the stream; nothing more is ever sent.
fn assert_closed(conn: &mut Conn, log: &Rc<RefCell<Log>>) {
    assert!(!conn.is_open());
    assert!(log.borrow().dropped);
    let sent = log.borrow().sent.len();
    assert_eq!(result(conn, LONG), Err(ExchangeError::Closed));
    assert_eq!(log.borrow().sent.len(), sent);
}

#[test]
fn split_bytes_make_one_reply_and_the_connection_is_reused() {
    let replies = [frame(b"{\"id\":\"1\"}"), frame(b"{\"id\":\"2\"}")];
    // Byte by byte, with interruptions, and the second reply glued to the end of the first.
    let mut steps = Vec::new();
    for byte in &replies[0][..replies[0].len() - 1] {
        steps.push(Step::Fail(ErrorKind::Interrupted));
        steps.push(Step::Bytes(vec![*byte]));
    }
    let mut glued = vec![*replies[0].last().unwrap()];
    glued.extend_from_slice(&replies[1]);
    steps.push(Step::Bytes(glued));

    let (mut stream, log) = scripted(steps);
    stream.write_chunk = 3;
    stream.write_faults.push_back(ErrorKind::Interrupted);
    stream.flush_fault = Some(ErrorKind::Interrupted);
    let mut conn = FrameConnection::new(stream);
    let request = frame(b"{\"synthetic\":true}");
    assert_eq!(&*conn.exchange(&request, LONG).unwrap(), &replies[0][..]);
    assert_eq!(log.borrow().sent, request);
    assert_eq!(log.borrow().flushes, 1);
    // Only the first reply was taken from the stream.
    assert_eq!(log.borrow().read, replies[0].len());
    assert_eq!(&*conn.exchange(&request, LONG).unwrap(), &replies[1][..]);
    assert!(conn.is_open());
}

#[test]
fn largest_reply_fits_and_one_more_byte_is_refused_before_its_body() {
    let largest = frame(&[b' '; 16_384]);
    let (mut conn, _) = connection(vec![Step::Bytes(largest.clone())]);
    assert_eq!(result(&mut conn, LONG), Ok(largest));

    for declared in [0u32, 16_385, u32::MAX] {
        let mut bytes = declared.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[b'x'; 64]);
        let (mut conn, log) = connection(vec![Step::Bytes(bytes)]);
        assert_eq!(result(&mut conn, LONG), Err(ExchangeError::InvalidReply));
        assert_eq!(log.borrow().read, 4, "{declared}");
        assert_closed(&mut conn, &log);
    }
}

#[test]
fn malformed_request_sends_nothing_and_keeps_the_connection() {
    let reply = frame(b"{}");
    let (mut conn, log) = connection(vec![Step::Bytes(reply.clone())]);
    let mut short = frame(b"{}");
    short.pop();
    let mut long = frame(b"{}");
    long.push(b' ');
    for bad in [
        vec![],
        vec![0, 0, 0],
        frame(b""),
        short,
        long,
        frame(&[b' '; 16_385]),
    ] {
        let got = conn.exchange(&bad, LONG).map(|r| r.to_vec());
        assert_eq!(got, Err(ExchangeError::InvalidRequest));
    }
    assert!(log.borrow().sent.is_empty());
    assert_eq!(result(&mut conn, LONG), Ok(reply));
}

#[test]
fn every_stream_failure_closes_the_connection() {
    let whole = frame(b"{\"id\":\"1\"}");
    let cases = [
        (vec![], ExchangeError::Lost),
        (vec![Step::Bytes(whole[..3].to_vec())], ExchangeError::Lost),
        (vec![Step::Bytes(whole[..9].to_vec())], ExchangeError::Lost),
        (
            vec![
                Step::Bytes(whole[..9].to_vec()),
                Step::Fail(ErrorKind::ConnectionReset),
            ],
            ExchangeError::Lost,
        ),
        (vec![Step::Lie], ExchangeError::Lost),
        (
            vec![
                Step::Bytes(whole[..9].to_vec()),
                Step::Fail(ErrorKind::TimedOut),
            ],
            ExchangeError::TimedOut,
        ),
        (
            vec![Step::Fail(ErrorKind::WouldBlock)],
            ExchangeError::TimedOut,
        ),
    ];
    for (steps, expected) in cases {
        let (mut conn, log) = connection(steps);
        assert_eq!(result(&mut conn, LONG), Err(expected));
        assert_closed(&mut conn, &log);
    }
}

#[test]
fn a_failed_send_never_reads_a_reply() {
    let reply = || vec![Step::Bytes(frame(b"{}"))];
    let (mut stream, write_log) = scripted(reply());
    stream.write_faults.push_back(ErrorKind::BrokenPipe);
    let (mut full, full_log) = scripted(reply());
    full.write_chunk = 0;
    let (mut unflushed, flush_log) = scripted(reply());
    unflushed.flush_fault = Some(ErrorKind::BrokenPipe);
    for (stream, log) in [
        (stream, write_log),
        (full, full_log),
        (unflushed, flush_log),
    ] {
        let mut conn = FrameConnection::new(stream);
        assert_eq!(result(&mut conn, LONG), Err(ExchangeError::Lost));
        assert_eq!(log.borrow().read, 0);
        assert_closed(&mut conn, &log);
    }
}

#[test]
fn one_limit_covers_the_whole_exchange() {
    // Each call is quick, but the bytes never stop trickling in.
    let trickle = frame(&[b' '; 200])
        .into_iter()
        .flat_map(|b| [Step::Sleep(Duration::from_millis(5)), Step::Bytes(vec![b])])
        .collect();
    let (mut conn, log) = connection(trickle);
    let limit = Duration::from_millis(60);
    assert_eq!(result(&mut conn, limit), Err(ExchangeError::TimedOut));
    {
        let log = log.borrow();
        assert!(log.timeouts.iter().all(|t| !t.is_zero() && *t <= limit));
        assert!(log.timeouts.windows(2).all(|w| w[1] <= w[0]));
    }
    assert_closed(&mut conn, &log);

    // The last byte arrives, but too late.
    let whole = frame(b"{}");
    let (mut conn, log) = connection(vec![
        Step::Bytes(whole[..5].to_vec()),
        Step::Late(limit, whole[5..].to_vec()),
    ]);
    assert_eq!(result(&mut conn, limit), Err(ExchangeError::TimedOut));
    assert_closed(&mut conn, &log);

    let (mut conn, log) = connection(vec![Step::Bytes(whole)]);
    let got = result(&mut conn, Duration::ZERO);
    assert_eq!(got, Err(ExchangeError::TimedOut));
    assert!(log.borrow().sent.is_empty());
    assert_closed(&mut conn, &log);
}

#[test]
fn a_panicking_stream_leaves_the_connection_closed() {
    let (mut conn, log) = connection(vec![Step::Bytes(frame(b"{}")[..5].to_vec()), Step::Panic]);
    let caught = catch_unwind(AssertUnwindSafe(|| result(&mut conn, LONG).is_ok()));
    assert!(caught.is_err());
    assert_closed(&mut conn, &log);
}

#[test]
fn close_drops_the_stream() {
    let (mut conn, log) = connection(vec![Step::Bytes(frame(b"{}"))]);
    conn.close();
    assert_closed(&mut conn, &log);
    assert!(log.borrow().sent.is_empty());
}

#[test]
fn debug_output_shows_no_reply_bytes() {
    let (mut conn, _) = connection(vec![Step::Bytes(frame(b"{\"k\":\"synthetic\"}"))]);
    let reply = conn.exchange(&frame(b"{}"), LONG).unwrap();
    assert_eq!(format!("{reply:?}"), "ReplyFrame(..)");
}
