//! Shared by the runtime build script, binding generators and cargo-winelib.
//! Keep this module independent of Cargo features and the host architecture.
use std::env;

/// Resolve the two axes. Only the CLI, which chooses a Rust target *after*
/// resolving the execution backend, passes `None` for `rust_target`.
pub fn resolve(
    rust_target: Option<&str>,
    target: Option<&str>,
    memory: Option<&str>,
) -> Result<(&'static str, &'static str), String> {
    let native = match rust_target {
        None | Some("x86_64-unknown-linux-gnu") => "x86_64",
        Some("i686-unknown-linux-gnu") => "i386",
        Some(other) => {
            return Err(format!(
                "unsupported Rust TARGET={other}; expected Linux GNU x86 or x86-64"
            ))
        }
    };
    let target = match target.unwrap_or(native) {
        "x86_64" => "x86_64",
        "i386" => "i386",
        "wow64" => "wow64",
        other => {
            return Err(format!(
                "unsupported WINELIB_TARGET={other:?}; expected x86_64, i386 or wow64"
            ))
        }
    };
    if let Some(triple) = rust_target {
        if (native == "i386") != (target == "i386") {
            return Err(format!(
                "WINELIB_TARGET={target} is incompatible with Rust TARGET={triple}"
            ));
        }
    }
    let default = if target == "wow64" { "mixed" } else { "native" };
    let memory = match (target, memory.unwrap_or(default)) {
        ("i386" | "x86_64", "native") => "native",
        ("wow64", "mixed") => "mixed",
        ("x86_64" | "wow64", "low31") => "low31",
        ("x86_64" | "wow64", "low32") => "low32",
        (_, other) => {
            return Err(format!(
                "unsupported WINELIB_MEMORY={other:?} for WINELIB_TARGET={target}"
            ))
        }
    };
    Ok((target, memory))
}

pub fn pointer_width(target: &str) -> &'static str {
    if target == "x86_64" {
        "64"
    } else {
        "32"
    }
}

/// Call from each package's build script that needs the Winelib cfgs.
/// Panics on unsupported combinations rather than generating a different ABI.
#[track_caller]
pub fn configure() -> (&'static str, &'static str) {
    fn input(key: &str) -> Option<String> {
        println!("cargo::rerun-if-env-changed={key}");
        env::var_os(key).map(|s| {
            s.into_string()
                .unwrap_or_else(|_| panic!("invalid UTF-8 in {key}"))
        })
    }
    let triple = env::var("TARGET").expect("Winelib selection requires Cargo's TARGET");
    let (target, memory) = resolve(
        Some(&triple),
        input("WINELIB_TARGET").as_deref(),
        input("WINELIB_MEMORY").as_deref(),
    )
    .unwrap_or_else(|e| panic!("winelib: {e}"));
    for (key, values, selected) in [
        ("winelib_target", r#""x86_64", "i386", "wow64""#, target),
        (
            "winelib_pointer_width",
            r#""32", "64""#,
            pointer_width(target),
        ),
        (
            "winelib_memory",
            r#""native", "mixed", "low31", "low32""#,
            memory,
        ),
    ] {
        assert!(
            env::var_os(format!("CARGO_CFG_{}", key.to_ascii_uppercase())).is_none(),
            "winelib: do not set {key} via rustc flags; use WINELIB_TARGET and WINELIB_MEMORY"
        );
        println!("cargo::rustc-check-cfg=cfg({key}, values({values}))");
        println!("cargo::rustc-cfg={key}=\"{selected}\"");
    }
    (target, memory)
}
