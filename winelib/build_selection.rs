//! Resolve the Windows backend and memory policy for a Cargo target.
//!
//! The Rust target describes the Linux application. For example, an x86-64
//! application can call Win64 directly or use WoW64 for Win32. Use [`configure`]
//! in a build script and [`resolve`] when no Cargo directives should be emitted.
use std::env;

/// Return the `(backend, memory)` pair, filling in its defaults.
/// Only the CLI chooses the backend before the Rust target and passes `None`
/// for `rust_target`. Build scripts should use [`configure`] instead.
///
/// ```
/// use winelib_bindgen::selection::{pointer_width, resolve};
/// let host = Some("x86_64-unknown-linux-gnu");
/// assert_eq!(resolve(host, None, None)?, ("x86_64", "native"));
/// let selected = resolve(host, Some("wow64"), None)?;
/// assert_eq!(selected, ("wow64", "mixed"));
/// assert_eq!(pointer_width(selected.0), "32");
/// # Ok::<(), String>(())
/// ```
///
/// # Errors
///
/// Rejects unknown names, unsupported triples and incompatible selections.
pub fn resolve(
    rust_target: Option<&str>,
    target: Option<&str>,
    memory: Option<&str>,
) -> Result<(&'static str, &'static str), String> {
    let (native, is_macos) = match rust_target {
        None | Some("x86_64-unknown-linux-gnu") => ("x86_64", false),
        Some("i686-unknown-linux-gnu") => ("i386", false),
        Some("x86_64-apple-darwin") => ("x86_64", true),
        Some(other) => {
            return Err(format!(
                "unsupported Rust TARGET={other}; expected Linux GNU x86 or x86-64, or x86_64-apple-darwin"
            ))
        }
    };
    let target = match target.unwrap_or(native) {
        "wow64" => "wow64",
        "x86_64" => "x86_64",
        t if is_macos => {
            return Err(format!(
                "WINELIB_TARGET={t} is not supported on x86_64-apple-darwin; macOS currently supports x86_64 (PE64 bridge) and wow64 (PE32 bridge)"
            ))
        }
        "i386" => "i386",
        "dual" => "dual",
        other => {
            return Err(format!(
                "unsupported WINELIB_TARGET={other:?}; expected x86_64, i386, wow64 or dual"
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
    let default = if matches!(target, "wow64" | "dual") {
        "mixed"
    } else {
        "native"
    };
    let memory = match (target, memory.unwrap_or(default)) {
        ("i386" | "x86_64", "native") => "native",
        ("wow64" | "dual", "mixed") => "mixed",
        ("x86_64" | "wow64" | "dual", "low31") => "low31",
        ("x86_64" | "wow64" | "dual", "low32") => "low32",
        (_, other) => {
            return Err(format!(
                "unsupported WINELIB_MEMORY={other:?} for WINELIB_TARGET={target}"
            ))
        }
    };
    Ok((target, memory))
}

/// Windows pointer width (`"32"`, `"64"` or `"dual"`) for a backend from [`resolve`].
/// This is not the Rust pointer width when the backend is `wow64` or `dual`.
pub fn pointer_width(target: &str) -> &'static str {
    match target {
        "x86_64" => "64",
        "dual" => "dual",
        _ => "32",
    }
}

/// Emit Cargo directives for `winelib_target`, `winelib_pointer_width` and
/// `winelib_memory`, and return the selected `(backend, memory)` pair.
///
/// Call this in `build.rs` if the package reads those cfgs but does not
/// generate application bindings. Generation already calls it for you.
/// Dependencies do not inherit another package's `rustc-cfg` directives.
///
/// # Panics
///
/// Panics outside a Cargo build script without `TARGET`, on unsupported
/// selections or if these cfgs were set via compiler flags.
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
        (
            "winelib_target",
            r#""x86_64", "i386", "wow64", "dual""#,
            target,
        ),
        (
            "winelib_pointer_width",
            r#""32", "64", "dual""#,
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
    println!("cargo::rustc-check-cfg=cfg(winelib_app)");
    println!("cargo::rustc-check-cfg=cfg(winelib_pe64)");
    (target, memory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_linux_and_macos_targets() {
        assert_eq!(resolve(None, None, None).unwrap(), ("x86_64", "native"));
        assert_eq!(
            resolve(Some("x86_64-unknown-linux-gnu"), None, None).unwrap(),
            ("x86_64", "native")
        );
        assert_eq!(
            resolve(Some("i686-unknown-linux-gnu"), None, None).unwrap(),
            ("i386", "native")
        );
        assert_eq!(
            resolve(Some("x86_64-apple-darwin"), None, None).unwrap(),
            ("x86_64", "native")
        );
        assert_eq!(
            resolve(Some("x86_64-apple-darwin"), Some("x86_64"), Some("low31")).unwrap(),
            ("x86_64", "low31")
        );
        assert_eq!(
            resolve(Some("x86_64-apple-darwin"), Some("x86_64"), Some("low32")).unwrap(),
            ("x86_64", "low32")
        );
        assert!(resolve(Some("x86_64-apple-darwin"), Some("x86_64"), Some("mixed")).is_err());
        assert_eq!(
            resolve(Some("x86_64-apple-darwin"), Some("wow64"), None).unwrap(),
            ("wow64", "mixed")
        );
        assert_eq!(
            resolve(Some("x86_64-apple-darwin"), Some("wow64"), Some("low31")).unwrap(),
            ("wow64", "low31")
        );
        assert_eq!(
            resolve(Some("x86_64-apple-darwin"), Some("wow64"), Some("low32")).unwrap(),
            ("wow64", "low32")
        );
        assert!(resolve(Some("x86_64-apple-darwin"), Some("wow64"), Some("native")).is_err());
        for unsupported in ["i386", "dual", "other"] {
            let err = resolve(Some("x86_64-apple-darwin"), Some(unsupported), None).unwrap_err();
            assert!(err.contains("is not supported on x86_64-apple-darwin"), "{err}");
        }
    }
}
