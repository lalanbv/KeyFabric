//! Just enough DER to tell whether a certificate may sign others. webpki takes a trust
//! anchor's word for it: it uses the name and key of any certificate it is given.

const SEQUENCE: u8 = 0x30;
const BOOLEAN: u8 = 0x01;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OBJECT_ID: u8 = 0x06;
/// `extensions [3] EXPLICIT` in `TBSCertificate`.
const EXTENSIONS: u8 = 0xa3;
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
/// `keyCertSign` is bit 5, counted from the most significant.
const KEY_CERT_SIGN: u8 = 0x80 >> 5;

/// Splits the first element off `input`: tag, content, rest. Lengths must be in DER's one
/// shortest form.
fn split(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, first], rest) = input.split_first_chunk::<2>()?;
    let (len, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81 => {
            let (&[a], rest) = rest.split_first_chunk::<1>()?;
            (usize::from(a), rest)
        }
        0x82 => {
            let (&bytes, rest) = rest.split_first_chunk::<2>()?;
            (usize::from(u16::from_be_bytes(bytes)), rest)
        }
        // Certificates here end at 4 096 bytes.
        _ => return None,
    };
    let shortest = match first {
        0x81 => len > 0x7f,
        0x82 => len > 0xff,
        _ => true,
    };
    let (content, rest) = rest.split_at_checked(len)?;
    shortest.then_some((tag, content, rest))
}

/// The content of `input`, if it is exactly one element with `tag`.
fn only(input: &[u8], tag: u8) -> Option<&[u8]> {
    match split(input)? {
        (found, content, []) if found == tag => Some(content),
        _ => None,
    }
}

/// Whether `cert` is one whole certificate that calls itself a CA and, if it restricts its
/// key's usage, allows it to sign certificates.
pub(crate) fn is_ca(cert: &[u8]) -> bool {
    ca_extensions(cert).unwrap_or(false)
}

fn ca_extensions(cert: &[u8]) -> Option<bool> {
    let (SEQUENCE, mut tbs, _) = split(only(cert, SEQUENCE)?)? else {
        return None;
    };
    let mut list = loop {
        let (tag, content, rest) = split(tbs)?;
        if tag == EXTENSIONS {
            break only(content, SEQUENCE)?;
        }
        tbs = rest;
    };
    let (mut ca, mut may_sign) = (None, None);
    while !list.is_empty() {
        let (SEQUENCE, extension, rest) = split(list)? else {
            return None;
        };
        list = rest;
        let (OBJECT_ID, id, value) = split(extension)? else {
            return None;
        };
        let value = match split(value)? {
            (BOOLEAN, _, value) => value,
            _ => value,
        };
        let value = only(value, OCTET_STRING)?;
        let seen = match id {
            BASIC_CONSTRAINTS => {
                let is_ca = matches!(split(only(value, SEQUENCE)?), Some((BOOLEAN, [0xff], _)));
                ca.replace(is_ca)
            }
            KEY_USAGE => {
                // The first byte counts the unused bits.
                let bits = only(value, BIT_STRING)?.get(1)?;
                may_sign.replace(bits & KEY_CERT_SIGN != 0)
            }
            _ => None,
        };
        // An extension may appear only once.
        if seen.is_some() {
            return None;
        }
    }
    Some(ca? && may_sign.unwrap_or(true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_shortest_length_form_is_read() {
        let element = |length: &[u8], len: usize| {
            let mut bytes = vec![OCTET_STRING];
            bytes.extend_from_slice(length);
            bytes.extend(vec![7; len]);
            bytes
        };
        for (length, len, good) in [
            (&[0x7f][..], 0x7f, true),
            (&[0x81, 0x80], 0x80, true),
            (&[0x82, 1, 0], 0x100, true),
            (&[0x81, 0x7f], 0x7f, false),
            (&[0x82, 0, 0xff], 0xff, false),
            (&[0x80], 0, false),
            (&[0x83, 0, 1, 0], 0x100, false),
            (&[3], 2, false),
        ] {
            let bytes = element(length, len);
            let content = only(&bytes, OCTET_STRING);
            assert_eq!(content.map(<[u8]>::len), good.then_some(len), "{length:x?}");
        }
        assert!(only(&[OCTET_STRING, 1, 7, 0], OCTET_STRING).is_none());
        assert!(only(&[OCTET_STRING, 0], BOOLEAN).is_none());
        assert!(split(&[OCTET_STRING]).is_none());
    }
}
