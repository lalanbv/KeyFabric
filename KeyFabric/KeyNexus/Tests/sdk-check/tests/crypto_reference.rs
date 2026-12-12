//! `keynexus-core` 的 `sha256`、`hmac_sha256` 与 `constant_time_eq_32` 独立核对。
//!
//! 预期来源：FIPS 180-4 附录示例与 NIST 长消息、RFC 4231 第 4 节测试用例，
//! 以及 RustCrypto `sha2` / `hmac` 作为独立参照的逐长度差分。SDK 自带的合同
//! MAC 黄金向量只用 33 字节密钥，未触及「密钥长于分组先哈希」分支和填充边界，
//! 这里补齐。

use hmac::{Hmac, Mac};
use keynexus_core::{constant_time_eq_32, hmac_sha256, sha256};
use sha2::{Digest, Sha256};

fn unhex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// 确定性字节序列；`seed` 区分密钥与数据，避免两者相同。
fn pattern(len: usize, seed: u32) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u32).wrapping_mul(2_654_435_761).wrapping_add(seed) >> 24) as u8)
        .collect()
}

fn reference_sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn reference_hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

#[test]
fn sha256_matches_fips_180_4_examples() {
    let cases: [(&[u8], &str); 4] = [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        // 56 字节：长度字段放不进同一分组，需追加一整块填充。
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        ),
    ];
    for (message, digest) in cases {
        assert_eq!(
            sha256(message).as_slice(),
            unhex(digest),
            "{} byte message",
            message.len()
        );
    }
}

#[test]
fn sha256_matches_the_one_million_a_message() {
    let message = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256(&message).as_slice(),
        unhex("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
    );
}

#[test]
fn sha256_matches_the_reference_at_every_length_up_to_1024_bytes() {
    // 覆盖 0–1024 的每个长度，含 55/56/63/64/119/120 等填充与分组边界。
    for len in 0..=1024 {
        let data = pattern(len, 0x5eed);
        assert_eq!(sha256(&data), reference_sha256(&data), "length {len}");
    }
    for len in [4096, 65_535, 65_536, 65_537] {
        let data = pattern(len, 0x5eed);
        assert_eq!(sha256(&data), reference_sha256(&data), "length {len}");
    }
}

#[test]
fn hmac_sha256_matches_rfc_4231_test_cases() {
    struct Case {
        name: &'static str,
        key: Vec<u8>,
        data: Vec<u8>,
        /// 用例 5 只公布前 128 位。
        mac: &'static str,
    }
    let long_key = vec![0xaa; 131];
    let cases = [
        Case {
            name: "4.2",
            key: vec![0x0b; 20],
            data: b"Hi There".to_vec(),
            mac: "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        },
        Case {
            name: "4.3",
            key: b"Jefe".to_vec(),
            data: b"what do ya want for nothing?".to_vec(),
            mac: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        },
        Case {
            name: "4.4",
            key: vec![0xaa; 20],
            data: vec![0xdd; 50],
            mac: "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        },
        Case {
            name: "4.5",
            key: (1..=25).collect(),
            data: vec![0xcd; 50],
            mac: "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        },
        Case {
            name: "4.6",
            key: vec![0x0c; 20],
            data: b"Test With Truncation".to_vec(),
            mac: "a3b6167473100ee06e0c796c2955552b",
        },
        Case {
            name: "4.7",
            key: long_key.clone(),
            data: b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            mac: "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
        },
        Case {
            name: "4.8",
            key: long_key,
            data: b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
            mac: "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
        },
    ];
    for case in cases {
        let expected = unhex(case.mac);
        let actual = hmac_sha256(&case.key, &case.data);
        assert_eq!(
            &actual[..expected.len()],
            expected,
            "RFC 4231 {}",
            case.name
        );
    }
}

#[test]
fn hmac_sha256_matches_the_reference_across_key_and_data_lengths() {
    // 密钥 0–200 字节跨过 64 字节分组：等于 64 时直接使用，长于 64 时先哈希。
    let data_lengths = [0, 1, 31, 32, 55, 56, 63, 64, 65, 119, 120, 128, 300];
    for key_len in 0..=200 {
        let key = pattern(key_len, 0x006b_6579);
        for data_len in data_lengths {
            let data = pattern(data_len, 0x6461_7461);
            assert_eq!(
                hmac_sha256(&key, &data),
                reference_hmac(&key, &data),
                "key {key_len} bytes, data {data_len} bytes"
            );
        }
    }
}

#[test]
fn a_key_longer_than_the_block_is_its_digest_and_a_block_sized_key_is_not() {
    // RFC 2104：长于分组的密钥先换成其摘要，因此与摘要作密钥的结果相同。
    let data = b"keynexus-sdk-check";
    for len in [65, 131, 1000] {
        let key = pattern(len, 0x1d);
        assert_eq!(
            hmac_sha256(&key, data),
            hmac_sha256(&sha256(&key), data),
            "{len} byte key"
        );
    }
    // 恰好 64 字节的密钥不哈希：与其摘要作密钥的结果必须不同。
    let key = pattern(64, 0x1d);
    assert_ne!(hmac_sha256(&key, data), hmac_sha256(&sha256(&key), data));
}

#[test]
fn constant_time_eq_32_rejects_a_difference_in_any_bit() {
    let base = <[u8; 32]>::try_from(pattern(32, 0xc0de)).expect("32 bytes");
    assert!(constant_time_eq_32(&base, &base));
    assert!(constant_time_eq_32(&[0; 32], &[0; 32]));
    assert!(!constant_time_eq_32(&[0; 32], &[0xff; 32]));
    for byte in 0..32 {
        for bit in 0..8 {
            let mut other = base;
            other[byte] ^= 1 << bit;
            assert!(!constant_time_eq_32(&base, &other), "byte {byte} bit {bit}");
            assert!(
                !constant_time_eq_32(&other, &base),
                "byte {byte} bit {bit} (swapped)"
            );
        }
    }
}
