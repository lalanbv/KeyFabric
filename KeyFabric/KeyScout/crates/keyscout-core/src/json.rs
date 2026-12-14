//! Bounded, strict JSON reader for one `keyfabric/0` response body.
//!
//! The body is parsed once into a flat node list that borrows the frame. Strings stay
//! escaped until a caller decodes them into its own buffer, so a secret is only ever
//! copied into a destination the caller controls (and wipes). Rules, from
//! `Docs/Contracts/0/README.md` (请求帧) and `credential-responses.md` (帧和当前请求):
//! RFC 8259 grammar, UTF-8, first byte `{` and last byte `}`, nesting depth at most 6
//! (the root object is depth 1, arrays count). Member-name duplicates and unknown members
//! are judged by callers on decoded names through [`Doc::exact`].

pub(crate) const MAX_DEPTH: usize = 6;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Invalid;

type R<T> = Result<T, Invalid>;

#[derive(Clone, Copy, Debug)]
enum Kind {
    /// Members are `links[first..first + 2 * count]` as (name, value) pairs.
    Object {
        first: u32,
        count: u32,
    },
    /// Items are `links[first..first + count]`.
    Array {
        first: u32,
        count: u32,
    },
    /// Raw bytes between the quotes.
    Str,
    Number,
    True,
    False,
    Null,
}

#[derive(Clone, Copy, Debug)]
struct Node {
    kind: Kind,
    start: u32,
    end: u32,
}

/// Index of a parsed value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct NodeId(u32);

/// Reusable parse state. After the first few responses it no longer allocates.
#[derive(Default)]
pub(crate) struct Parser {
    nodes: Vec<Node>,
    links: Vec<u32>,
    scratch: Vec<u32>,
}

pub(crate) struct Doc<'p, 'f> {
    text: &'f [u8],
    nodes: &'p [Node],
    links: &'p [u32],
}

impl Parser {
    /// Parses `body` (already length-checked) and returns the root object.
    pub(crate) fn parse<'p, 'f>(&'p mut self, body: &'f [u8]) -> R<(Doc<'p, 'f>, NodeId)> {
        self.nodes.clear();
        self.links.clear();
        self.scratch.clear();
        if body.first() != Some(&b'{') || body.last() != Some(&b'}') {
            return Err(Invalid);
        }
        core::str::from_utf8(body).map_err(|_| Invalid)?;
        let mut reader = Reader {
            text: body,
            at: 0,
            parser: self,
        };
        let root = reader.value(1)?;
        if reader.at != body.len() {
            return Err(Invalid);
        }
        Ok((
            Doc {
                text: body,
                nodes: &self.nodes,
                links: &self.links,
            },
            root,
        ))
    }
}

struct Reader<'a, 'f> {
    text: &'f [u8],
    at: usize,
    parser: &'a mut Parser,
}

impl Reader<'_, '_> {
    fn peek(&self) -> Option<u8> {
        self.text.get(self.at).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> R<()> {
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(Invalid)
        }
    }

    fn push(&mut self, kind: Kind, start: usize) -> R<NodeId> {
        let id = u32::try_from(self.parser.nodes.len()).map_err(|_| Invalid)?;
        self.parser.nodes.push(Node {
            kind,
            start: u32::try_from(start).map_err(|_| Invalid)?,
            end: u32::try_from(self.at).map_err(|_| Invalid)?,
        });
        Ok(NodeId(id))
    }

    /// Parses one value. `depth` is the depth this value would have if it is a container.
    fn value(&mut self, depth: usize) -> R<NodeId> {
        self.skip_ws();
        let start = self.at;
        match self.peek().ok_or(Invalid)? {
            b'{' => self.container(depth, start, true),
            b'[' => self.container(depth, start, false),
            b'"' => {
                self.string()?;
                self.push(Kind::Str, start)
            }
            b't' => self.literal(b"true", Kind::True, start),
            b'f' => self.literal(b"false", Kind::False, start),
            b'n' => self.literal(b"null", Kind::Null, start),
            b'-' | b'0'..=b'9' => {
                self.number()?;
                self.push(Kind::Number, start)
            }
            _ => Err(Invalid),
        }
    }

    fn literal(&mut self, word: &[u8], kind: Kind, start: usize) -> R<NodeId> {
        if !self.text[self.at..].starts_with(word) {
            return Err(Invalid);
        }
        self.at += word.len();
        self.push(kind, start)
    }

    fn container(&mut self, depth: usize, start: usize, object: bool) -> R<NodeId> {
        if depth > MAX_DEPTH {
            return Err(Invalid);
        }
        self.at += 1;
        let mark = self.parser.scratch.len();
        let close = if object { b'}' } else { b']' };
        self.skip_ws();
        if self.peek() == Some(close) {
            self.at += 1;
        } else {
            loop {
                if object {
                    self.skip_ws();
                    let name_start = self.at;
                    if self.peek() != Some(b'"') {
                        return Err(Invalid);
                    }
                    self.string()?;
                    let name = self.push(Kind::Str, name_start)?;
                    self.parser.scratch.push(name.0);
                    self.skip_ws();
                    self.expect(b':')?;
                }
                let item = self.value(depth + 1)?;
                self.parser.scratch.push(item.0);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => self.at += 1,
                    Some(c) if c == close => {
                        self.at += 1;
                        break;
                    }
                    _ => return Err(Invalid),
                }
            }
        }
        let first = u32::try_from(self.parser.links.len()).map_err(|_| Invalid)?;
        let children = self.parser.scratch.len() - mark;
        self.parser
            .links
            .extend_from_slice(&self.parser.scratch[mark..]);
        self.parser.scratch.truncate(mark);
        let count =
            u32::try_from(if object { children / 2 } else { children }).map_err(|_| Invalid)?;
        let kind = if object {
            Kind::Object { first, count }
        } else {
            Kind::Array { first, count }
        };
        self.push(kind, start)
    }

    /// Checks one string: no raw control bytes, valid escapes, paired surrogates.
    fn string(&mut self) -> R<()> {
        self.at += 1;
        loop {
            let byte = self.peek().ok_or(Invalid)?;
            self.at += 1;
            match byte {
                b'"' => return Ok(()),
                0x00..=0x1f => return Err(Invalid),
                b'\\' => {
                    let esc = self.peek().ok_or(Invalid)?;
                    self.at += 1;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let unit = self.hex4()?;
                            if (0xDC00..=0xDFFF).contains(&unit) {
                                return Err(Invalid);
                            }
                            if (0xD800..=0xDBFF).contains(&unit) {
                                if !self.text[self.at..].starts_with(b"\\u") {
                                    return Err(Invalid);
                                }
                                self.at += 2;
                                let low = self.hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(Invalid);
                                }
                            }
                        }
                        _ => return Err(Invalid),
                    }
                }
                _ => {}
            }
        }
    }

    fn hex4(&mut self) -> R<u16> {
        let digits = self.text.get(self.at..self.at + 4).ok_or(Invalid)?;
        let mut unit = 0u16;
        for &d in digits {
            let v = (d as char).to_digit(16).ok_or(Invalid)?;
            unit = (unit << 4) | v as u16;
        }
        self.at += 4;
        Ok(unit)
    }

    fn number(&mut self) -> R<()> {
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return Err(Invalid),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Invalid);
            }
            self.digits();
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Invalid);
            }
            self.digits();
        }
        Ok(())
    }

    fn digits(&mut self) {
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
    }
}

impl<'f> Doc<'_, 'f> {
    fn node(&self, id: NodeId) -> Node {
        self.nodes[id.0 as usize]
    }

    /// Byte length of the value's original JSON text.
    pub(crate) fn raw_len(&self, id: NodeId) -> usize {
        let n = self.node(id);
        (n.end - n.start) as usize
    }

    pub(crate) fn is_null(&self, id: NodeId) -> bool {
        matches!(self.node(id).kind, Kind::Null)
    }

    pub(crate) fn boolean(&self, id: NodeId) -> R<bool> {
        match self.node(id).kind {
            Kind::True => Ok(true),
            Kind::False => Ok(false),
            _ => Err(Invalid),
        }
    }

    /// A JSON integer written only with ASCII digits (no sign, fraction or exponent).
    pub(crate) fn unsigned(&self, id: NodeId) -> R<u64> {
        let n = self.node(id);
        if !matches!(n.kind, Kind::Number) {
            return Err(Invalid);
        }
        let text = &self.text[n.start as usize..n.end as usize];
        let mut value = 0u64;
        for &d in text {
            if !d.is_ascii_digit() {
                return Err(Invalid);
            }
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(d - b'0')))
                .ok_or(Invalid)?;
        }
        Ok(value)
    }

    pub(crate) fn array(&self, id: NodeId) -> R<impl Iterator<Item = NodeId> + '_> {
        match self.node(id).kind {
            Kind::Array { first, count } => Ok(self.links
                [first as usize..(first + count) as usize]
                .iter()
                .map(|&i| NodeId(i))),
            _ => Err(Invalid),
        }
    }

    fn members(&self, id: NodeId) -> R<&[u32]> {
        match self.node(id).kind {
            Kind::Object { first, count } => {
                Ok(&self.links[first as usize..(first + 2 * count) as usize])
            }
            _ => Err(Invalid),
        }
    }

    /// Requires `id` to be an object whose decoded member names are exactly `required`
    /// plus any subset of `optional`, each at most once. Returns values in the order of
    /// `required` followed by `optional` (absent optional members are `None`).
    pub(crate) fn exact<const N: usize>(
        &self,
        id: NodeId,
        names: [(&str, bool); N],
    ) -> R<[Option<NodeId>; N]> {
        let members = self.members(id)?;
        let mut found = [None; N];
        for pair in members.chunks_exact(2) {
            let name = NodeId(pair[0]);
            let slot = names
                .iter()
                .position(|(n, _)| self.str_eq(name, n))
                .ok_or(Invalid)?;
            if found[slot].replace(NodeId(pair[1])).is_some() {
                return Err(Invalid);
            }
        }
        for (i, (_, required)) in names.iter().enumerate() {
            if *required && found[i].is_none() {
                return Err(Invalid);
            }
        }
        Ok(found)
    }

    /// Decodes a string value into `out`, returning the decoded length.
    /// Fails if `id` is not a string or the decoded bytes do not fit.
    pub(crate) fn decode_into(&self, id: NodeId, out: &mut [u8]) -> R<usize> {
        let n = self.node(id);
        if !matches!(n.kind, Kind::Str) {
            return Err(Invalid);
        }
        let raw = &self.text[n.start as usize + 1..n.end as usize - 1];
        let mut len = 0usize;
        let mut put = |bytes: &[u8]| -> R<()> {
            let end = len.checked_add(bytes.len()).ok_or(Invalid)?;
            out.get_mut(len..end).ok_or(Invalid)?.copy_from_slice(bytes);
            len = end;
            Ok(())
        };
        let mut i = 0;
        while i < raw.len() {
            let start = i;
            while i < raw.len() && raw[i] != b'\\' {
                i += 1;
            }
            put(&raw[start..i])?;
            if i == raw.len() {
                break;
            }
            // Escapes were validated while parsing.
            let esc = raw[i + 1];
            i += 2;
            let simple = match esc {
                b'"' => Some(b'"'),
                b'\\' => Some(b'\\'),
                b'/' => Some(b'/'),
                b'b' => Some(0x08),
                b'f' => Some(0x0c),
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                _ => None,
            };
            if let Some(b) = simple {
                put(&[b])?;
                continue;
            }
            let unit = hex(&raw[i..i + 4]);
            i += 4;
            let scalar = if (0xD800..=0xDBFF).contains(&unit) {
                let low = hex(&raw[i + 2..i + 6]);
                i += 6;
                0x10000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00)
            } else {
                u32::from(unit)
            };
            let c = char::from_u32(scalar).ok_or(Invalid)?;
            let mut buf = [0u8; 4];
            put(c.encode_utf8(&mut buf).as_bytes())?;
        }
        Ok(len)
    }

    /// Compares a string value with `expected` after decoding, without a scratch buffer
    /// larger than the expected text.
    pub(crate) fn str_eq(&self, id: NodeId, expected: &str) -> bool {
        let mut probe = [0u8; 65];
        if expected.len() >= probe.len() {
            return false;
        }
        // One spare byte: a longer decoded value overflows and compares unequal.
        matches!(
            self.decode_into(id, &mut probe[..=expected.len()]),
            Ok(len) if &probe[..len] == expected.as_bytes()
        )
    }

    /// Decodes a string of at most `N` bytes into a fixed array.
    pub(crate) fn small_str<const N: usize>(&self, id: NodeId) -> R<([u8; N], usize)> {
        let mut out = [0u8; N];
        let len = self.decode_into(id, &mut out)?;
        Ok((out, len))
    }
}

fn hex(digits: &[u8]) -> u16 {
    digits.iter().fold(0u16, |acc, &d| {
        (acc << 4) | (d as char).to_digit(16).unwrap_or(0) as u16
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(text: &str) -> bool {
        Parser::default().parse(text.as_bytes()).is_ok()
    }

    #[test]
    fn grammar_and_framing() {
        assert!(ok(r#"{}"#));
        assert!(ok("{ \"a\" :\t[1, -0.5e+3, true, false, null, \"x\"]\r\n}"));
        for bad in [
            " {}",
            "{} ",
            "[]",
            "{\"a\":1,}",
            "{\"a\" 1}",
            "{\"a\":01}",
            "{\"a\":1.}",
            "{\"a\":.1}",
            "{\"a\":+1}",
            "{\"a\":tru}",
            "{\"a\":\"\x01\"}",
            "{\"a\":\"\\x\"}",
            "{\"a\":\"\\ud800\"}",
            "{\"a\":\"\\udc00\"}",
            "{\"a\":\"\\ud800\\u0041\"}",
            "{\"a\":\"\\u12\"}",
            "{'a':1}",
            "{\"a\":1}}",
            "{\"a\"}",
        ] {
            assert!(!ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn depth_counts_arrays_and_stops_at_six() {
        assert!(ok(r#"{"a":{"b":{"c":{"d":{"e":[]}}}}}"#));
        assert!(!ok(r#"{"a":{"b":{"c":{"d":{"e":[[]]}}}}}"#));
    }

    #[test]
    fn names_are_compared_after_decoding_and_must_be_unique() {
        let mut p = Parser::default();
        let (doc, root) = p
            .parse(br#"{"\u0069d":"1","x":"a\/\u00e9\ud83d\ude00"}"#)
            .unwrap();
        let [id, x] = doc.exact(root, [("id", true), ("x", true)]).unwrap();
        assert!(doc.str_eq(id.unwrap(), "1"));
        let (bytes, len) = doc.small_str::<16>(x.unwrap()).unwrap();
        assert_eq!(&bytes[..len], "a/é😀".as_bytes());

        let mut p = Parser::default();
        let (doc, root) = p.parse(br#"{"id":"1","\u0069d":"2"}"#).unwrap();
        assert!(doc.exact(root, [("id", true)]).is_err());
        let mut p = Parser::default();
        let (doc, root) = p.parse(br#"{"id":"1","extra":0}"#).unwrap();
        assert!(doc.exact(root, [("id", true)]).is_err());
        assert!(doc.exact(root, [("id", true), ("extra", false)]).is_ok());
    }

    #[test]
    fn unsigned_accepts_only_plain_digits() {
        let mut p = Parser::default();
        let (doc, root) = p
            .parse(br#"{"a":900000,"b":-0,"c":1.0,"d":1e3,"e":18446744073709551616}"#)
            .unwrap();
        let [a, b, c, d, e] = doc
            .exact(
                root,
                [
                    ("a", true),
                    ("b", true),
                    ("c", true),
                    ("d", true),
                    ("e", true),
                ],
            )
            .unwrap();
        assert_eq!(doc.unsigned(a.unwrap()).ok(), Some(900_000));
        for n in [b, c, d, e] {
            assert!(doc.unsigned(n.unwrap()).is_err());
        }
    }
}
