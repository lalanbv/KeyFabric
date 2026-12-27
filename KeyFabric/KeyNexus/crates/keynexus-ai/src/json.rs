//! Strict reader for the few fields the adapters need from an untrusted response.
//!
//! Nothing is kept for fields that are skipped, so a body costs no more memory than itself.

use std::borrow::Cow;

/// The text is not JSON, or a field has another type than expected. Carries no content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Malformed;

const MAX_DEPTH: usize = 64;

pub(crate) struct Reader<'a> {
    text: &'a str,
    at: usize,
    depth: usize,
}

/// Reads one complete document. Anything but whitespace after it is an error.
pub(crate) fn document<'a, T>(
    body: &'a [u8],
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, Malformed>,
) -> Result<T, Malformed> {
    let text = std::str::from_utf8(body).map_err(|_| Malformed)?;
    let mut reader = Reader {
        text,
        at: 0,
        depth: 0,
    };
    let value = read(&mut reader)?;
    match reader.peek() {
        None => Ok(value),
        Some(_) => Err(Malformed),
    }
}

/// Stores a field once. A repeated field is an error, not a choice between two values.
pub(crate) fn once<T>(field: &mut Option<T>, value: T) -> Result<(), Malformed> {
    if field.replace(value).is_some() {
        return Err(Malformed);
    }
    Ok(())
}

impl<'a> Reader<'a> {
    /// Next significant byte, not consumed.
    fn peek(&mut self) -> Option<u8> {
        let bytes = self.text.as_bytes();
        while matches!(bytes.get(self.at), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
        bytes.get(self.at).copied()
    }

    fn take(&mut self, expected: u8) -> Result<(), Malformed> {
        if self.peek() != Some(expected) {
            return Err(Malformed);
        }
        self.at += 1;
        Ok(())
    }

    fn enter(&mut self, open: u8) -> Result<(), Malformed> {
        self.take(open)?;
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Malformed);
        }
        Ok(())
    }

    /// Consumes `,` (more follows) or `close` (the end).
    fn more(&mut self, close: u8) -> Result<bool, Malformed> {
        let next = self.peek().ok_or(Malformed)?;
        self.at += 1;
        if next == close {
            self.depth -= 1;
            return Ok(false);
        }
        if next == b',' {
            Ok(true)
        } else {
            Err(Malformed)
        }
    }

    /// Calls `field` for each name. It must consume exactly the value.
    pub(crate) fn object(
        &mut self,
        mut field: impl FnMut(&mut Self, &str) -> Result<(), Malformed>,
    ) -> Result<(), Malformed> {
        self.enter(b'{')?;
        if self.peek() == Some(b'}') {
            return self.more(b'}').map(|_| ());
        }
        loop {
            let name = self.string()?;
            self.take(b':')?;
            field(self, &name)?;
            if !self.more(b'}')? {
                return Ok(());
            }
        }
    }

    /// Calls `item` for each element. It must consume exactly the element.
    pub(crate) fn array(
        &mut self,
        mut item: impl FnMut(&mut Self) -> Result<(), Malformed>,
    ) -> Result<(), Malformed> {
        self.enter(b'[')?;
        if self.peek() == Some(b']') {
            return self.more(b']').map(|_| ());
        }
        loop {
            item(self)?;
            if !self.more(b']')? {
                return Ok(());
            }
        }
    }

    pub(crate) fn string(&mut self) -> Result<Cow<'a, str>, Malformed> {
        self.take(b'"')?;
        let start = self.at;
        let mut decoded: Option<String> = None;
        let mut plain = start;
        loop {
            match self.text.as_bytes().get(self.at).ok_or(Malformed)? {
                b'"' => {
                    let rest = &self.text[plain..self.at];
                    self.at += 1;
                    return Ok(match decoded {
                        None => Cow::Borrowed(rest),
                        Some(mut text) => {
                            text.push_str(rest);
                            Cow::Owned(text)
                        }
                    });
                }
                b'\\' => {
                    let text = decoded.get_or_insert_default();
                    text.push_str(&self.text[plain..self.at]);
                    self.at += 1;
                    let c = self.escape()?;
                    decoded.get_or_insert_default().push(c);
                    plain = self.at;
                }
                0..=0x1f => return Err(Malformed),
                _ => self.at += 1,
            }
        }
    }

    fn escape(&mut self) -> Result<char, Malformed> {
        let kind = *self.text.as_bytes().get(self.at).ok_or(Malformed)?;
        self.at += 1;
        Ok(match kind {
            b'"' => '"',
            b'\\' => '\\',
            b'/' => '/',
            b'b' => '\u{8}',
            b'f' => '\u{c}',
            b'n' => '\n',
            b'r' => '\r',
            b't' => '\t',
            b'u' => {
                let first = self.hex4()?;
                let code = if (0xd800..0xdc00).contains(&first) {
                    if self.text.as_bytes().get(self.at..self.at + 2) != Some(b"\\u") {
                        return Err(Malformed);
                    }
                    self.at += 2;
                    let second = self.hex4()?;
                    if !(0xdc00..0xe000).contains(&second) {
                        return Err(Malformed);
                    }
                    0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                } else {
                    first
                };
                char::from_u32(code).ok_or(Malformed)?
            }
            _ => return Err(Malformed),
        })
    }

    fn hex4(&mut self) -> Result<u32, Malformed> {
        let digits = self
            .text
            .as_bytes()
            .get(self.at..self.at + 4)
            .ok_or(Malformed)?;
        let mut code = 0;
        for &digit in digits {
            code = code * 16 + (digit as char).to_digit(16).ok_or(Malformed)?;
        }
        self.at += 4;
        Ok(code)
    }

    /// `null` or a missing field are the same to the adapters.
    pub(crate) fn nullable<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Malformed>,
    ) -> Result<Option<T>, Malformed> {
        if self.peek() == Some(b'n') {
            self.word("null")?;
            return Ok(None);
        }
        read(self).map(Some)
    }

    pub(crate) fn boolean(&mut self) -> Result<bool, Malformed> {
        let value = self.peek() == Some(b't');
        self.word(if value { "true" } else { "false" })?;
        Ok(value)
    }

    fn word(&mut self, word: &str) -> Result<(), Malformed> {
        self.peek();
        if !self.text.as_bytes()[self.at..].starts_with(word.as_bytes()) {
            return Err(Malformed);
        }
        self.at += word.len();
        Ok(())
    }

    /// Checks and drops one value of any type.
    pub(crate) fn skip(&mut self) -> Result<(), Malformed> {
        match self.peek().ok_or(Malformed)? {
            b'{' => self.object(|r, _| r.skip()),
            b'[' => self.array(Self::skip),
            b'"' => self.string().map(|_| ()),
            b't' | b'f' => self.boolean().map(|_| ()),
            b'n' => self.word("null"),
            _ => self.number(),
        }
    }

    /// The string, or `None` after dropping a value of another type.
    pub(crate) fn string_or_skip(&mut self) -> Result<Option<Cow<'a, str>>, Malformed> {
        if self.peek() == Some(b'"') {
            return self.string().map(Some);
        }
        self.skip().map(|()| None)
    }

    fn digits(&mut self) -> usize {
        let from = self.at;
        while matches!(self.text.as_bytes().get(self.at), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at - from
    }

    fn eat(&mut self, options: &[u8]) -> bool {
        let found = matches!(self.text.as_bytes().get(self.at), Some(b) if options.contains(b));
        self.at += usize::from(found);
        found
    }

    /// <summary>在原始文本上核对一个有限数字，复用语法扫描，不复制或保存整条向量。</summary>
    pub(crate) fn finite_number(&mut self) -> Result<(), Malformed> {
        self.peek();
        let start = self.at;
        self.number()?;
        if self.text[start..self.at]
            .parse::<f64>()
            .is_ok_and(f64::is_finite)
        {
            Ok(())
        } else {
            Err(Malformed)
        }
    }

    fn number(&mut self) -> Result<(), Malformed> {
        self.eat(b"-");
        let leading_zero = self.text.as_bytes().get(self.at) == Some(&b'0');
        let whole = self.digits();
        if whole == 0 || (leading_zero && whole > 1) {
            return Err(Malformed);
        }
        if self.eat(b".") && self.digits() == 0 {
            return Err(Malformed);
        }
        if self.eat(b"eE") {
            self.eat(b"+-");
            if self.digits() == 0 {
                return Err(Malformed);
            }
        }
        Ok(())
    }
}

/// Appends `text` as a JSON string literal.
pub(crate) fn push_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid(text: &str) -> bool {
        document(text.as_bytes(), Reader::skip).is_ok()
    }

    #[test]
    fn accepts_only_complete_json() {
        for text in [
            "null",
            " [1, -0.5e+3, true, false, {\"a\": []}] ",
            "{}",
            "\"\\ud83d\\ude00 \\n\"",
        ] {
            assert!(valid(text), "{text}");
        }
        for text in [
            "",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "{\"a\"}",
            "01",
            "1.",
            "1e",
            "-",
            "+1",
            "nul",
            "\"\\ud83d\"",
            "\"\\udc00\"",
            "\"\\x\"",
            "\"\\u12\"",
            "\"a\nb\"",
            "\"open",
            "{} {}",
            "[1 2]",
            "<html>",
        ] {
            assert!(!valid(text), "{text}");
        }
        assert!(document(b"\"\xff\"", Reader::skip).is_err());
    }

    #[test]
    fn nesting_is_bounded() {
        let nested = |n: usize| "[".repeat(n) + &"]".repeat(n);
        assert!(valid(&nested(MAX_DEPTH)));
        assert!(!valid(&nested(MAX_DEPTH + 1)));
        assert!(!valid(&"[".repeat(1 << 20)));
        // Siblings do not add up.
        assert!(valid(&format!("[{}[]]", "[],".repeat(1000))));
    }

    #[test]
    fn strings_survive_a_round_trip() {
        let original = "a\"b\\c\u{1}é😀/";
        let mut text = String::new();
        push_string(&mut text, original);
        let decoded = document(text.as_bytes(), |r| r.string().map(Cow::into_owned)).unwrap();
        assert_eq!(decoded, original);
        assert_eq!(
            document(b"\"\\u0061\\ud83d\\ude00z\"", |r| r
                .string()
                .map(Cow::into_owned)),
            Ok("a😀z".to_string())
        );
    }

    #[test]
    fn a_repeated_field_is_refused() {
        let read = |text: &str| {
            document(text.as_bytes(), |r| {
                let mut id = None;
                r.object(|r, name| match name {
                    "id" => once(&mut id, r.string()?.into_owned()),
                    _ => r.skip(),
                })?;
                id.ok_or(Malformed)
            })
        };
        assert_eq!(read(r#"{"id":"a","x":1,"x":2}"#), Ok("a".to_string()));
        assert_eq!(read(r#"{"id":"a","id":"b"}"#), Err(Malformed));
        assert_eq!(read(r#"{"id":"a","\u0069d":"b"}"#), Err(Malformed));
        assert_eq!(read("{}"), Err(Malformed));
    }
}
