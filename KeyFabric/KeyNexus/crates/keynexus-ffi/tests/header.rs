//! The header is written by hand. Everything in it that Rust also knows must agree.

use std::collections::BTreeSet;

use keynexus_ffi::{CONSTANTS, KF_NEXUS_ABI_VERSION, KF_STRUCT_VERSION, OFFSETS, SIZES};

/// One header with what Rust knows about it.
struct Side {
    header: &'static str,
    sources: &'static [&'static str],
    functions: usize,
    constants: &'static [(&'static str, u32)],
    sizes: &'static [(&'static str, usize)],
    offsets: &'static [(&'static str, &'static str, usize)],
}

const LOCAL: Side = Side {
    header: include_str!("../include/keynexus.h"),
    sources: &[
        include_str!("../src/host.rs"),
        include_str!("../src/slot.rs"),
        include_str!("../src/attempt.rs"),
    ],
    functions: 25,
    constants: CONSTANTS,
    sizes: SIZES,
    offsets: OFFSETS,
};

#[cfg(all(feature = "control", any(windows, target_os = "linux")))]
const CONTROL: Side = Side {
    header: include_str!("../include/keynexus_control.h"),
    sources: &[
        include_str!("../src/control.rs"),
        include_str!("../src/control/events.rs"),
        include_str!("../src/control/onboarding.rs"),
        include_str!("../src/control/settings.rs"),
    ],
    functions: 33,
    constants: keynexus_ffi::control::CONSTANTS,
    sizes: keynexus_ffi::control::SIZES,
    offsets: keynexus_ffi::control::OFFSETS,
};

const SIDES: &[Side] = &[
    LOCAL,
    #[cfg(all(feature = "control", any(windows, target_os = "linux")))]
    CONTROL,
];

/// The header without its comments, and with the same line ends in every checkout.
fn code(header: &str) -> String {
    let header = header.replace("\r\n", "\n");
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
    for side in SIDES {
        let code = code(side.header);
        let listed: BTreeSet<_> = code
            .split("enum {")
            .skip(1)
            .flat_map(|body| body.split('}').next().unwrap().split(','))
            .filter_map(|item| item.split_once('='))
            .map(|(name, value)| (name.trim(), value.trim().parse().unwrap()))
            .collect();
        assert_eq!(listed, side.constants.iter().copied().collect());
    }
    let code = code(LOCAL.header);
    for (name, value) in [
        ("KF_NEXUS_ABI_VERSION", KF_NEXUS_ABI_VERSION),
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
    for side in SIDES {
        let code = code(side.header);
        let asserted: BTreeSet<_> = code
            .lines()
            .filter_map(|line| line.strip_prefix("KF_STATIC_ASSERT("))
            .map(|line| line.split_once(", \"layout\"").unwrap().0.to_owned())
            .collect();
        let sizes = side
            .sizes
            .iter()
            .map(|(t, n)| format!("sizeof({t}) == {n}"));
        let offsets = side
            .offsets
            .iter()
            .map(|(t, field, n)| format!("offsetof({t}, {field}) == {n}"));
        assert_eq!(asserted, sizes.chain(offsets).collect());
    }
}

/// Exported functions, with the number of their parameters.
#[test]
fn functions_agree() {
    let count = |parameters: &str| match parameters.trim() {
        "" | "void" => 0,
        some => some.trim_end_matches(',').split(',').count(),
    };
    for side in SIDES {
        let code = code(side.header);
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
        let exported: BTreeSet<_> = side
            .sources
            .iter()
            .flat_map(|source| source.split("#[unsafe(no_mangle)]").skip(1))
            .map(|item| {
                let item = item.split_once("extern \"C\" fn ").unwrap().1;
                let parameters = item.split_once('(').unwrap().1.split(')').next().unwrap();
                (name(item).to_owned(), count(parameters))
            })
            .collect();
        assert_eq!(declared, exported);
        assert_eq!(exported.len(), side.functions);
    }
}
