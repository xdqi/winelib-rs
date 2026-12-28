//! Exercise the Wine version boundaries and named initialization without Wine.
#![cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    target_pointer_width = "64"
))]

#[path = "wow64/mixed/native.rs"]
mod native;
use native::{resolve, Initializers, Plan};

#[test]
fn ui_and_activation_changed_in_different_releases() {
    for (version, ui, expected) in [
        ("10.0", false, Plan::Legacy),
        ("11.0", false, Plan::Legacy),
        ("11.16", false, Plan::Legacy),
        ("11.17", true, Plan::SplitUi),
        ("11.18", true, Plan::Integrated),
        ("12.0-rc3 (Staging)", true, Plan::Integrated),
    ] {
        assert_eq!(Plan::detect(version, ui), Some(expected));
        assert_eq!(Plan::detect(version, !ui), None);
        assert_eq!(expected.check_ui(0, 10), ui);
        assert_eq!(expected.check_ui(0xc0000001, 0), !ui);
        assert!(!expected.check_ui(0, 0));
        assert!(!expected.check_ui(0xc0000005, 0));
        assert!(!expected.check_ui(0xc0000001, 10));
    }
    for v in [
        "",
        "9.0",
        "13.0",
        "11",
        "11.017",
        "11.24",
        "11.17-rc1",
        "10.21",
        "12.0-rc",
        "12.0-rc99",
        "12.0-custom",
    ] {
        assert_eq!(Plan::detect(v, true), None, "{v}");
        assert_eq!(Plan::detect(v, false), None, "{v}");
    }
}

const BASE: u64 = 0x6fff_0000_0000;
const TEXT: u64 = BASE + 0x1000;
const ANCHORS: [u64; 2] = [TEXT, TEXT + 16];
const PE: usize = 0x80;
const SECTION: usize = PE + 24 + 240;
const SYMBOLS: usize = 0x400;

fn put32(buf: &mut [u8], at: usize, value: usize) {
    buf[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

// The first function has an auxiliary record. All real names are in the
// string table; a similarly named cold symbol must not match the initializer.
fn fixture() -> Vec<u8> {
    let mut b = vec![0; SYMBOLS + 6 * 18 + 4];
    b[..2].copy_from_slice(b"MZ");
    put32(&mut b, 60, PE);
    b[PE..PE + 4].copy_from_slice(b"PE\0\0");
    b[PE + 4..PE + 6].copy_from_slice(&0x8664u16.to_le_bytes());
    b[PE + 6] = 1;
    put32(&mut b, PE + 12, SYMBOLS);
    put32(&mut b, PE + 16, 6);
    b[PE + 20] = 240;
    b[PE + 23] = 0x20;
    b[PE + 24..PE + 26].copy_from_slice(&0x20bu16.to_le_bytes());
    put32(&mut b, PE + 24 + 56, 0x2000);
    put32(&mut b, SECTION + 8, 0x100);
    put32(&mut b, SECTION + 12, 0x1000);
    put32(&mut b, SECTION + 16, 0x200);
    put32(&mut b, SECTION + 20, 0x200);
    put32(&mut b, SECTION + 36, 0x60000020);
    let strings = b.len() - 4;
    for (i, name) in [
        (0, "NtQuerySystemTime"),
        (2, "RtlLcidToLocaleName"),
        (3, "locale_init"),
        (4, "actctx_init"),
        (5, "locale_init.cold"),
    ] {
        let at = SYMBOLS + 18 * i;
        let offset = b.len() - strings;
        put32(&mut b, at + 4, offset);
        put32(&mut b, at + 8, i.saturating_sub(1) * 16);
        b[at + 12] = 1;
        b[at + 14] = 0x20;
        b[at + 16] = 2;
        b.extend_from_slice(name.as_bytes());
        b.push(0);
    }
    b[SYMBOLS + 17] = 1;
    let length = b.len() - strings;
    put32(&mut b, strings, length);
    b
}

fn lookup(b: &[u8], plan: Plan) -> Option<Initializers> {
    resolve(b, plan, BASE, ANCHORS, TEXT..TEXT + 0x100)
}

#[test]
fn resolve_the_whole_plan_before_initializing() {
    let mut b = fixture();
    for plan in [Plan::Legacy, Plan::SplitUi, Plan::Integrated] {
        let expected = Initializers {
            actctx: (plan != Plan::Integrated).then_some(TEXT + 48),
            locale: TEXT + 32,
        };
        assert_eq!(lookup(&b, plan), Some(expected));
    }
    b[SYMBOLS + 4 * 18] = b'x'; // remove actctx_init
    assert_eq!(lookup(&b, Plan::Legacy), None);
    assert_eq!(lookup(&b, Plan::SplitUi), None);
    assert_eq!(lookup(&b, Plan::Integrated).unwrap().actctx, None);
    b[SYMBOLS + 3 * 18] = b'x';
    assert_eq!(lookup(&b, Plan::Integrated), None);
}

#[test]
fn reject_truncation_ambiguity_wrong_types_and_bad_addresses() {
    let b = fixture();
    assert!(lookup(&b, Plan::Legacy).is_some());
    for len in 0..b.len() {
        assert_eq!(lookup(&b[..len], Plan::Legacy), None);
    }
    let locale = SYMBOLS + 3 * 18;
    for (index, value) in [
        (PE + 4, 0),
        (PE + 16, 0),
        (PE + 24, 0),
        (SECTION + 39, 0xe0),
        (SECTION + 39, 0x40),
        (locale + 14, 0),
        (locale + 16, 3),
        (locale + 12, 2),
        (locale + 9, 1),
        (locale + 8, 0),
        (locale + 17, 9),
        (locale + 4, 0),
        (SYMBOLS + 5 * 18 + 4, b[locale + 4]),
    ] {
        let mut bad = b.clone();
        bad[index] = value;
        assert_eq!(lookup(&bad, Plan::Legacy), None, "offset {index}");
    }
    assert_eq!(
        resolve(&b, Plan::Legacy, BASE, [TEXT, TEXT + 17], TEXT..TEXT + 256),
        None
    );
    assert_eq!(
        resolve(&b, Plan::Legacy, BASE, ANCHORS, TEXT..TEXT + 48),
        None
    );
    assert_eq!(
        resolve(&b, Plan::Legacy, u64::MAX, ANCHORS, TEXT..TEXT + 256),
        None
    );
}
