//! Bounded parsing of Windows security descriptor and DACL bytes.

use core::ffi::c_void;

const ACL_HEADER_BYTES: usize = 8;
const ACE_HEADER_BYTES: usize = 4;
const ACE_SID_OFFSET: usize = 8;
const SID_MIN_BYTES: usize = 8;
const SID_REVISION: u8 = 1;
const MAX_SID_SUBAUTHORITIES: u8 = 15;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const INHERIT_ONLY_ACE: u8 = 8;

/// Returns the SID bytes when `bytes` starts with a structurally valid SID.
///
/// The returned slice is bounded by the supplied buffer rather than by calling
/// `GetLengthSid` on an unchecked pointer. A truncated or unsupported SID returns `None`.
pub(crate) fn bounded_sid(bytes: &[u8]) -> Option<&[u8]> {
    let header = bytes.get(..2)?;
    if header[0] != SID_REVISION || header[1] > MAX_SID_SUBAUTHORITIES {
        return None;
    }
    let length = SID_MIN_BYTES + usize::from(header[1]) * 4;
    bytes.get(..length)
}

/// Locates a subobject pointer inside a bounded descriptor allocation without dereferencing it.
///
/// `descriptor` must describe storage returned by the same live Windows security descriptor
/// allocation as `component`. A null, preceding or out-of-range pointer returns `None`.
pub(crate) fn descriptor_tail(descriptor: &[u8], component: *const c_void) -> Option<&[u8]> {
    if component.is_null() {
        return None;
    }
    let offset = component.addr().checked_sub(descriptor.as_ptr().addr())?;
    descriptor.get(offset..)
}

/// Checks a bounded DACL against `others_may` and the trusted-SID predicate.
///
/// Returns `Some(true)` when every applicable allowed ACE is either trusted or grants no
/// rights outside `others_may`. Returns `Some(false)` for an unsupported applicable ACE type
/// or an untrusted allowed ACE with excess rights. Invalid ACL or ACE lengths and malformed
/// SIDs in allowed or denied ACEs return `None` so callers can fail closed.
pub(crate) fn dacl_is_private(
    acl: &[u8],
    others_may: u32,
    trusted: impl Fn(&[u8]) -> bool,
) -> Option<bool> {
    if acl.len() < ACL_HEADER_BYTES {
        return None;
    }
    let acl_size = usize::from(u16::from_le_bytes([acl[2], acl[3]]));
    let ace_count = usize::from(u16::from_le_bytes([acl[4], acl[5]]));
    let mut entries = acl.get(ACL_HEADER_BYTES..acl_size)?;
    for _ in 0..ace_count {
        let header = entries.get(..ACE_HEADER_BYTES)?;
        let ace_type = header[0];
        let inherit_only = header[1] & INHERIT_ONLY_ACE != 0;
        let ace_size = usize::from(u16::from_le_bytes([header[2], header[3]]));
        // Windows requires each ACE size to be a multiple of the DWORD alignment.
        if ace_size < ACE_HEADER_BYTES || ace_size % 4 != 0 {
            return None;
        }
        let (ace, remaining) = entries.split_at_checked(ace_size)?;
        entries = remaining;
        if !matches!(ace_type, ACCESS_ALLOWED_ACE_TYPE | ACCESS_DENIED_ACE_TYPE) {
            if inherit_only {
                continue;
            }
            return Some(false);
        }
        let mask_bytes: [u8; 4] = ace.get(ACE_HEADER_BYTES..ACE_SID_OFFSET)?.try_into().ok()?;
        let mask = u32::from_le_bytes(mask_bytes);
        let sid = bounded_sid(ace.get(ACE_SID_OFFSET..)?)?;
        // Denied and inherit-only entries do not grant rights on this object.
        if ace_type == ACCESS_ALLOWED_ACE_TYPE
            && !inherit_only
            && mask & !others_may != 0
            && !trusted(sid)
        {
            return Some(false);
        }
    }
    Some(true)
}

#[cfg(test)]
mod tests {
    use super::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, INHERIT_ONLY_ACE, bounded_sid,
        dacl_is_private, descriptor_tail,
    };

    const TRUSTED_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    const OTHER_SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0];

    fn sid(subauth_count: u8) -> Vec<u8> {
        let mut bytes = vec![1, subauth_count, 0, 0, 0, 0, 0, 5];
        for index in 0..subauth_count {
            bytes.extend_from_slice(&u32::from(index + 1).to_le_bytes());
        }
        bytes
    }

    fn ace(ace_type: u8, flags: u8, mask: u32, sid: &[u8]) -> Vec<u8> {
        let size = 8 + sid.len();
        let mut bytes = Vec::with_capacity(size);
        bytes.push(ace_type);
        bytes.push(flags);
        bytes.extend_from_slice(&u16::try_from(size).unwrap().to_le_bytes());
        bytes.extend_from_slice(&mask.to_le_bytes());
        bytes.extend_from_slice(sid);
        bytes
    }

    fn acl(entries: &[Vec<u8>]) -> Vec<u8> {
        let size = 8 + entries.iter().map(Vec::len).sum::<usize>();
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(&[2, 0]);
        bytes.extend_from_slice(&u16::try_from(size).unwrap().to_le_bytes());
        bytes.extend_from_slice(&u16::try_from(entries.len()).unwrap().to_le_bytes());
        bytes.extend_from_slice(&[0, 0]);
        for entry in entries {
            bytes.extend_from_slice(entry);
        }
        bytes
    }

    fn trusted(sid: &[u8]) -> bool {
        sid == TRUSTED_SID
    }

    #[test]
    fn bounded_sid_checks_revision_count_and_length() {
        assert_eq!(bounded_sid(&sid(0)), Some(&sid(0)[..]));
        assert_eq!(bounded_sid(&sid(15)), Some(&sid(15)[..]));
        assert_eq!(bounded_sid(&[2, 0, 0, 0, 0, 0, 0, 5]), None);
        assert_eq!(bounded_sid(&[1, 16, 0, 0, 0, 0, 0, 5]), None);
        assert_eq!(bounded_sid(&[1, 1, 0, 0, 0, 0, 0, 5]), None);
        assert_eq!(bounded_sid(&[1]), None);
    }

    #[test]
    fn dacl_accepts_trusted_and_permitted_entries_and_rejects_excess_rights() {
        let permitted = acl(&[
            ace(1, 0, 0xffff_ffff, OTHER_SID),
            ace(0, 8, 0xffff_ffff, OTHER_SID),
            ace(0, 0, 0xffff_ffff, TRUSTED_SID),
            ace(0, 0, 0x2, OTHER_SID),
        ]);
        assert_eq!(dacl_is_private(&permitted, 0x2, trusted), Some(true));

        let excessive = acl(&[ace(0, 0, 0x4, OTHER_SID)]);
        assert_eq!(dacl_is_private(&excessive, 0x2, trusted), Some(false));

        let unsupported = acl(&[ace(5, 0, 0x2, OTHER_SID)]);
        assert_eq!(dacl_is_private(&unsupported, 0x2, trusted), Some(false));
    }

    #[test]
    fn dacl_malformed_or_truncated_input_fails_closed() {
        let good = acl(&[ace(0, 0, 0x2, OTHER_SID)]);
        for length in 0..good.len() {
            assert_eq!(dacl_is_private(&good[..length], 0x2, trusted), None);
        }

        let mut bad_acl_size = good.clone();
        bad_acl_size[2..4].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(dacl_is_private(&bad_acl_size, 0x2, trusted), None);

        let mut bad_ace_count = good.clone();
        bad_ace_count[4..6].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(dacl_is_private(&bad_ace_count, 0x2, trusted), None);

        let mut tiny_ace = good.clone();
        tiny_ace[10..12].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(dacl_is_private(&tiny_ace, 0x2, trusted), None);

        let mut bad_sid = good;
        bad_sid[16] = 2;
        assert_eq!(dacl_is_private(&bad_sid, 0x2, trusted), None);
    }

    #[test]
    fn dacl_validates_ace_alignment_and_sids_even_without_access_grants() {
        let mut unaligned = ace(0, 0, 0x2, OTHER_SID);
        unaligned.push(0);
        let unaligned_size = u16::try_from(unaligned.len()).unwrap();
        unaligned[2..4].copy_from_slice(&unaligned_size.to_le_bytes());
        assert_eq!(dacl_is_private(&acl(&[unaligned]), 0x2, trusted), None);

        for (ace_type, flags) in [
            (ACCESS_DENIED_ACE_TYPE, 0),
            (ACCESS_ALLOWED_ACE_TYPE, INHERIT_ONLY_ACE),
        ] {
            let truncated = ace(ace_type, flags, 0x2, &OTHER_SID[..8]);
            assert_eq!(dacl_is_private(&acl(&[truncated]), 0x2, trusted), None);
        }
    }

    #[test]
    fn descriptor_tail_requires_a_pointer_inside_the_buffer() {
        let bytes = [1u8, 2, 3, 4];
        let inside = bytes[2..].as_ptr().cast();
        assert_eq!(descriptor_tail(&bytes, inside), Some(&bytes[2..]));
        let end = bytes[bytes.len()..].as_ptr().cast();
        assert_eq!(descriptor_tail(&bytes, end), Some(&[][..]));
        assert_eq!(descriptor_tail(&bytes, core::ptr::null()), None);
    }
}
