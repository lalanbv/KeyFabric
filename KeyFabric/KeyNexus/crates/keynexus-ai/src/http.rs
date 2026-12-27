//! One HTTP/1.1 request and its bounded response. No redirects, reuse or retries.

use keynexus_types::ProbeResultCode;
use keynexus_types::limits::MAX_CATALOG_PAGE_BYTES;
use zeroize::Zeroizing;

/// Status line and headers, including interim responses.
const MAX_HEAD_BYTES: usize = 32 * 1024;
/// Decoded body, for every kind of request.
pub(crate) const MAX_BODY_BYTES: usize = MAX_CATALOG_PAGE_BYTES;
const MAX_CHUNK_LINE: usize = 256;

/// Decrypted bytes of the response. `Ok(0)` only after the peer closed the stream properly.
pub(crate) trait Incoming {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ProbeResultCode>;
}

pub(crate) struct Request<'a> {
    /// Path with an optional query, both already encoded.
    pub(crate) target: &'a str,
    /// Value of `Host`.
    pub(crate) authority: &'a str,
    /// Further headers without secrets.
    pub(crate) headers: &'a [(&'a str, &'a str)],
    /// Sent as JSON with `POST`. Without it the request is a `GET`.
    pub(crate) body: Option<&'a str>,
}

impl Request<'_> {
    /// Encodes the request with the key in one header.
    ///
    /// The size is known up front, so no copy of the key is left behind by growing the buffer.
    pub(crate) fn encode(&self, header: (&str, &str), key: &[u8]) -> Zeroizing<Vec<u8>> {
        let body = self.body.unwrap_or("");
        let method = if self.body.is_some() { "POST" } else { "GET" };
        let before = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\n{}: {}",
            self.target, self.authority, header.0, header.1
        );
        let mut after = String::from(
            "\r\nAccept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        );
        for (name, value) in self.headers {
            after.push_str(&format!("{name}: {value}\r\n"));
        }
        if self.body.is_some() {
            after.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        after.push_str("\r\n");
        let size = before.len() + key.len() + after.len() + body.len();
        let mut out = Zeroizing::new(Vec::with_capacity(size));
        out.extend_from_slice(before.as_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(after.as_bytes());
        out.extend_from_slice(body.as_bytes());
        debug_assert_eq!(out.len(), size);
        out
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Framing {
    Length(usize),
    Chunked,
    UntilClose,
}

pub(crate) struct Response<S> {
    pub(crate) status: u16,
    is_json: bool,
    is_encoded: bool,
    framing: Framing,
    source: Buffered<S>,
}

impl<S: Incoming> Response<S> {
    /// Reads up to the end of the headers.
    pub(crate) fn read_head(source: S) -> Result<Self, ProbeResultCode> {
        let mut source = Buffered {
            source,
            buf: vec![0; 8 * 1024],
            start: 0,
            end: 0,
        };
        let mut budget = MAX_HEAD_BYTES;
        loop {
            let head = Head::read(&mut source, &mut budget)?;
            // An interim response announces nothing about the final one.
            if (100..200).contains(&head.status) && head.status != 101 {
                continue;
            }
            let framing = match (head.chunked, head.length) {
                (true, Some(_)) => return Err(ProbeResultCode::ProtocolIncompatible),
                (true, None) => Framing::Chunked,
                (false, Some(length)) => Framing::Length(length),
                (false, None) => Framing::UntilClose,
            };
            return Ok(Self {
                status: head.status,
                is_json: head.is_json.unwrap_or(false),
                is_encoded: head.is_encoded,
                framing,
                source,
            });
        }
    }

    /// Reads a complete JSON body. Any other media type or an encoded body is refused unread.
    pub(crate) fn read_json(mut self) -> Result<Vec<u8>, ProbeResultCode> {
        if !self.is_json || self.is_encoded {
            return Err(ProbeResultCode::ProtocolIncompatible);
        }
        let mut body = Vec::new();
        match self.framing {
            Framing::Length(length) => self.source.append_exact(&mut body, length)?,
            Framing::Chunked => loop {
                let line = self.source.line(MAX_CHUNK_LINE)?;
                let size = parse_chunk_size(&line)?;
                if size == 0 {
                    let mut budget = MAX_HEAD_BYTES;
                    // Trailers carry nothing the adapters use.
                    while !self.source.head_line(&mut budget)?.is_empty() {}
                    break;
                }
                self.source.append_exact(&mut body, size)?;
                // Anything but the CRLF here means the size was wrong, not that a limit was hit.
                match self.source.line(0) {
                    Ok(rest) if rest.is_empty() => {}
                    Err(ProbeResultCode::ResponseLimitExceeded) | Ok(_) => {
                        return Err(ProbeResultCode::ProtocolIncompatible);
                    }
                    Err(code) => return Err(code),
                }
            },
            Framing::UntilClose => {
                while self.source.fill()? {
                    let available = self.source.end - self.source.start;
                    self.source.append_exact(&mut body, available)?;
                }
            }
        }
        Ok(body)
    }
}

#[derive(Default)]
struct Head {
    status: u16,
    length: Option<usize>,
    chunked: bool,
    is_json: Option<bool>,
    is_encoded: bool,
}

impl Head {
    fn read<S: Incoming>(
        source: &mut Buffered<S>,
        budget: &mut usize,
    ) -> Result<Self, ProbeResultCode> {
        const BAD: ProbeResultCode = ProbeResultCode::ProtocolIncompatible;
        let mut head = Self {
            status: parse_status(&source.head_line(budget)?).ok_or(BAD)?,
            ..Self::default()
        };
        loop {
            let line = source.head_line(budget)?;
            if line.is_empty() {
                return Ok(head);
            }
            let colon = line.iter().position(|&b| b == b':').ok_or(BAD)?;
            let (name, value) = (&line[..colon], line[colon + 1..].trim_ascii());
            // This also refuses folded lines and a space before the colon.
            if name.is_empty() || !name.iter().all(|&b| is_token(b)) {
                return Err(BAD);
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                let length = parse_decimal(value).ok_or(BAD)?;
                if head.length.replace(length).is_some_and(|old| old != length) {
                    return Err(BAD);
                }
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                if head.chunked || !value.eq_ignore_ascii_case(b"chunked") {
                    return Err(BAD);
                }
                head.chunked = true;
            } else if name.eq_ignore_ascii_case(b"content-encoding") {
                head.is_encoded |= !value.eq_ignore_ascii_case(b"identity");
            } else if name.eq_ignore_ascii_case(b"content-type") {
                let media = value.split(|&b| b == b';').next().unwrap_or(value);
                let is_json = media.trim_ascii().eq_ignore_ascii_case(b"application/json");
                if head.is_json.replace(is_json).is_some() {
                    return Err(BAD);
                }
            }
        }
    }
}

fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn parse_status(line: &[u8]) -> Option<u16> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    let (code, reason) = rest.split_at_checked(3)?;
    if !(reason.is_empty() || reason[0] == b' ') {
        return None;
    }
    let status = parse_decimal(code)?;
    (100..600)
        .contains(&status)
        .then(|| u16::try_from(status).ok())?
}

fn parse_decimal(digits: &[u8]) -> Option<usize> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // Digits alone can only fail by being too large, which every caller's limit refuses anyway.
    Some(
        std::str::from_utf8(digits)
            .ok()?
            .parse()
            .unwrap_or(usize::MAX),
    )
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, ProbeResultCode> {
    let digits = line.split(|&b| b == b';').next().unwrap_or(line);
    let digits = digits.trim_ascii_end();
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(ProbeResultCode::ProtocolIncompatible);
    }
    let text = std::str::from_utf8(digits).map_err(|_| ProbeResultCode::ProtocolIncompatible)?;
    Ok(usize::from_str_radix(text, 16).unwrap_or(usize::MAX))
}

struct Buffered<S> {
    source: S,
    buf: Vec<u8>,
    start: usize,
    end: usize,
}

impl<S: Incoming> Buffered<S> {
    /// Makes at least one byte available. `false` at the end of the stream.
    fn fill(&mut self) -> Result<bool, ProbeResultCode> {
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
            self.end = self.source.read(&mut self.buf)?;
        }
        Ok(self.start < self.end)
    }

    /// Reads a line of at most `max` bytes, without its CRLF.
    fn line(&mut self, max: usize) -> Result<Vec<u8>, ProbeResultCode> {
        let mut line = Vec::new();
        loop {
            if !self.fill()? {
                return Err(ProbeResultCode::TransportFailed);
            }
            let byte = self.buf[self.start];
            self.start += 1;
            if byte == b'\n' {
                return match line.pop() {
                    Some(b'\r') => Ok(line),
                    _ => Err(ProbeResultCode::ProtocolIncompatible),
                };
            }
            if line.last() == Some(&b'\r') {
                return Err(ProbeResultCode::ProtocolIncompatible);
            }
            if line.len() > max {
                return Err(ProbeResultCode::ResponseLimitExceeded);
            }
            line.push(byte);
        }
    }

    fn head_line(&mut self, budget: &mut usize) -> Result<Vec<u8>, ProbeResultCode> {
        // 响应头和尾部字段共享同一规则，先为本行的回车换行保留两字节。
        let remaining = budget
            .checked_sub(2)
            .ok_or(ProbeResultCode::ResponseLimitExceeded)?;
        let line = self.line(remaining)?;
        *budget = remaining - line.len();
        Ok(line)
    }

    fn append_exact(&mut self, body: &mut Vec<u8>, size: usize) -> Result<(), ProbeResultCode> {
        // Checked before reading, so an announced oversize body is not downloaded.
        if size > MAX_BODY_BYTES - body.len() {
            return Err(ProbeResultCode::ResponseLimitExceeded);
        }
        let mut left = size;
        while left > 0 {
            if !self.fill()? {
                return Err(ProbeResultCode::TransportFailed);
            }
            let part = left.min(self.end - self.start);
            body.extend_from_slice(&self.buf[self.start..self.start + part]);
            self.start += part;
            left -= part;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProbeResultCode::{ProtocolIncompatible, ResponseLimitExceeded, TransportFailed};

    /// Serves fixed bytes in pieces, then closes.
    struct Pieces<'a>(&'a [u8], usize);

    impl Incoming for Pieces<'_> {
        fn read(&mut self, buf: &mut [u8]) -> Result<usize, ProbeResultCode> {
            let n = self.0.len().min(self.1).min(buf.len());
            let (now, later) = self.0.split_at(n);
            buf[..n].copy_from_slice(now);
            self.0 = later;
            Ok(n)
        }
    }

    fn read(raw: &str, piece: usize) -> Result<(u16, Vec<u8>), ProbeResultCode> {
        let response = Response::read_head(Pieces(raw.as_bytes(), piece))?;
        let status = response.status;
        response.read_json().map(|body| (status, body))
    }

    const JSON: &str = "Content-Type: application/json\r\n";

    /// <summary>响应头上限包含最后一个空行，对分片和中间响应同样生效。</summary>
    #[test]
    fn header_limit_counts_both_final_line_endings() {
        let start = format!("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n{JSON}X: ");
        let fill = MAX_HEAD_BYTES - start.len() - 4;
        for extra in 0..=2 {
            let raw = format!("{start}{}\r\n\r\n[]", "a".repeat(fill + extra));
            let expected = if extra == 0 {
                Ok((200, b"[]".to_vec()))
            } else {
                Err(ResponseLimitExceeded)
            };
            assert_eq!(read(&raw, 257), expected);
        }
    }

    #[test]
    fn all_framings_give_the_same_body_however_it_is_split() {
        let raws = [
            format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length: 5\r\n\r\n[1,2]ignored"),
            format!(
                "HTTP/1.1 200\r\n{JSON}Transfer-Encoding: chunked\r\n\r\n2;x=y\r\n[1\r\n3 \r\n,2]\r\n0\r\nT: x\r\n\r\n"
            ),
            format!("HTTP/1.0 200 OK\r\n{JSON}\r\n[1,2]"),
            "HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\ncontent-type: Application/JSON; charset=utf-8\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n[1,2]".to_string(),
        ];
        for raw in &raws {
            for piece in [1, 2, 3, 7, 4096] {
                assert_eq!(read(raw, piece), Ok((200, b"[1,2]".to_vec())), "{raw}");
            }
        }
    }

    #[test]
    fn ambiguous_or_foreign_responses_are_refused() {
        for raw in [
            format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length: 2\r\nContent-Length: 3\r\n\r\n[] "),
            format!(
                "HTTP/1.1 200 OK\r\n{JSON}Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n[]"
            ),
            format!("HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: gzip, chunked\r\n\r\n[]"),
            format!(
                "HTTP/1.1 200 OK\r\n{JSON}Content-Encoding: gzip\r\nContent-Length: 2\r\n\r\n[]"
            ),
            format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length: +2\r\n\r\n[]"),
            format!("HTTP/1.1 200 OK\r\n{JSON}{JSON}Content-Length: 2\r\n\r\n[]"),
            format!("HTTP/1.1 200 OK\r\n{JSON} folded: x\r\nContent-Length: 2\r\n\r\n[]"),
            format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length : 2\r\n\r\n[]"),
            format!("HTTP/1.1 200 OK\n{JSON}Content-Length: 2\r\n\r\n[]"),
            format!(
                "HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: chunked\r\n\r\n2\r\n[]XX0\r\n\r\n"
            ),
            format!("HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: chunked\r\n\r\nzz\r\n"),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]".to_string(),
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\n[]".to_string(),
            format!("HTTP/2 200\r\n{JSON}\r\n[]"),
            format!("HTTP/1.1 2000\r\n{JSON}\r\n[]"),
            format!("HTTP/1.1 700 X\r\n{JSON}\r\n[]"),
        ] {
            assert_eq!(read(&raw, 4096), Err(ProtocolIncompatible), "{raw}");
        }
    }

    #[test]
    fn a_cut_response_is_not_a_short_one() {
        for raw in [
            "HTTP/1.1 200 OK\r\nContent-Ty".to_string(),
            format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length: 3\r\n\r\n[]"),
            format!("HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n"),
            format!("HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n0\r\n"),
        ] {
            assert_eq!(read(&raw, 4096), Err(TransportFailed), "{raw}");
        }
    }

    #[test]
    fn sizes_are_bounded_in_every_framing() {
        let full = "x".repeat(MAX_BODY_BYTES);
        let chunked = format!("HTTP/1.1 200 OK\r\n{JSON}Transfer-Encoding: chunked\r\n\r\n");
        let at_limit = [
            format!("HTTP/1.1 200 OK\r\n{JSON}Content-Length: {MAX_BODY_BYTES}\r\n\r\n{full}"),
            format!("{chunked}{MAX_BODY_BYTES:x}\r\n{full}\r\n0\r\n\r\n"),
            format!("HTTP/1.1 200 OK\r\n{JSON}\r\n{full}"),
        ];
        for raw in &at_limit {
            assert_eq!(read(raw, 8192).map(|r| r.1.len()), Ok(MAX_BODY_BYTES));
        }
        let over = [
            // Refused on the announcement alone: the body never comes.
            format!(
                "HTTP/1.1 200 OK\r\n{JSON}Content-Length: {}\r\n\r\n",
                MAX_BODY_BYTES + 1
            ),
            format!(
                "HTTP/1.1 200 OK\r\n{JSON}Content-Length: {}\r\n\r\n",
                "9".repeat(40)
            ),
            format!("{chunked}{}\r\n", "f".repeat(40)),
            format!("{chunked}{MAX_BODY_BYTES:x}\r\n{full}\r\n1\r\n"),
            format!("HTTP/1.1 200 OK\r\n{JSON}\r\n{full}x"),
            format!("HTTP/1.1 200 OK\r\nA: {}", "x".repeat(MAX_HEAD_BYTES)),
            format!(
                "HTTP/1.1 200 OK\r\n{}",
                "A: x\r\n".repeat(MAX_HEAD_BYTES / 6 + 1)
            ),
            "HTTP/1.1 100 Continue\r\n\r\n".repeat(MAX_HEAD_BYTES / 25 + 1),
        ];
        for raw in &over {
            assert_eq!(read(raw, 8192), Err(ResponseLimitExceeded), "{:.60}", raw);
        }
    }

    #[test]
    fn a_request_puts_the_key_in_one_header_only() {
        let request = Request {
            target: "/v1/models?limit=2",
            authority: "example.test:8443",
            headers: &[],
            body: None,
        };
        let encoded = request.encode(("Authorization", "Bearer "), b"kf_synthetic");
        assert_eq!(encoded.len(), encoded.capacity());
        assert_eq!(
            std::str::from_utf8(&encoded).unwrap(),
            "GET /v1/models?limit=2 HTTP/1.1\r\nHost: example.test:8443\r\n\
             Authorization: Bearer kf_synthetic\r\nAccept: application/json\r\n\
             Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        );
        let post = Request {
            headers: &[("x-version", "1")],
            body: Some("{}"),
            ..request
        };
        let encoded = post.encode(("Authorization", "Bearer "), b"kf_synthetic");
        let text = std::str::from_utf8(&encoded).unwrap();
        assert!(text.starts_with("POST ") && text.ends_with("\r\nContent-Length: 2\r\n\r\n{}"));
        assert!(text.contains("\r\nx-version: 1\r\n"));
        assert_eq!(text.matches("kf_synthetic").count(), 1);
    }
}
