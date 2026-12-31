//! The header is written by hand. Everything in it that Rust also knows must agree.

#![cfg(any(windows, target_os = "linux"))]

use std::collections::BTreeSet;

use keyscout_ffi::{CONSTANTS, KF_SCOUT_ABI_VERSION, KF_STRUCT_VERSION, OFFSETS, SIZES};

const HEADER: &str = include_str!("../include/keyscout.h");
const SOURCES: [&str; 5] = [
    include_str!("../src/batch.rs"),
    include_str!("../src/scout.rs"),
    include_str!("../src/session.rs"),
    include_str!("../src/settings.rs"),
    include_str!("../src/view.rs"),
];

/// The header without its comments, and with the same line ends in every checkout.
fn code() -> String {
    let header = HEADER.replace("\r\n", "\n");
    let mut code = String::new();
    let mut rest = header.as_str();
    while let Some((before, comment)) = rest.split_once("/*") {
        code.push_str(before);
        rest = comment.split_once("*/").unwrap().1;
    }
    code + rest
}

fn name(text: &str) -> &str {
    let end = text.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    &text[..end.unwrap_or(text.len())]
}

#[test]
fn constants_agree() {
    let code = code();
    let listed: BTreeSet<_> = code
        .split("enum {")
        .skip(1)
        .flat_map(|body| body.split('}').next().unwrap().split(','))
        .filter_map(|item| item.split_once('='))
        .map(|(name, value)| (name.trim(), value.trim().parse().unwrap()))
        .collect();
    assert_eq!(listed, CONSTANTS.iter().copied().collect());
    for (name, value) in [
        ("KF_SCOUT_ABI_VERSION", KF_SCOUT_ABI_VERSION),
        ("KF_STRUCT_VERSION", KF_STRUCT_VERSION),
    ] {
        assert!(
            code.contains(&format!("#define {name} {value}u\n")),
            "{name}"
        );
    }
}

#[test]
fn layouts_agree() {
    let code = code();
    let asserted: BTreeSet<_> = code
        .lines()
        .filter_map(|line| line.strip_prefix("KF_STATIC_ASSERT("))
        .map(|line| line.split_once(", \"layout\"").unwrap().0.to_owned())
        .collect();
    let sizes = SIZES.iter().map(|(t, n)| format!("sizeof({t}) == {n}"));
    let offsets = OFFSETS
        .iter()
        .map(|(t, field, n)| format!("offsetof({t}, {field}) == {n}"));
    assert_eq!(asserted, sizes.chain(offsets).collect());
}

/// Exported functions, with the number of their parameters.
#[test]
fn functions_agree() {
    let count = |parameters: &str| match parameters.trim() {
        "" | "void" => 0,
        some => some.trim_end_matches(',').split(',').count(),
    };
    let code = code();
    let declared: BTreeSet<_> = code
        .split(';')
        .filter_map(|item| item.trim_end().strip_suffix(')'))
        .filter_map(|item| item.split_once('('))
        .filter_map(|(before, parameters)| {
            let name = before.rsplit([' ', '\n']).next().unwrap();
            name.starts_with("kf_")
                .then(|| (name.to_owned(), count(parameters)))
        })
        .collect();
    let exported: BTreeSet<_> = SOURCES
        .iter()
        .flat_map(|source| source.split("#[unsafe(no_mangle)]").skip(1))
        .map(|item| {
            let item = item.split_once("extern \"C\" fn ").unwrap().1;
            let parameters = item.split_once('(').unwrap().1.split(')').next().unwrap();
            (name(item).to_owned(), count(parameters))
        })
        .collect();
    assert_eq!(declared, exported);
    assert!(exported.len() > 20);
}
