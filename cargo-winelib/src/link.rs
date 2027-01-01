//! Link the Rust staticlib against a self-emitted Wine EXE spec and clean-room
//! CRT with plain `gcc`. No Wine development tools are consulted.
use super::{check, image, output, selection::Selection, Result};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use winelib_bindgen::Target;

mod single;
pub(crate) mod soname;
mod spec;
pub use single::single;
pub(crate) use spec::build_spec;

pub fn relocatable(target: Target) -> Command {
    let mut ld = Command::new("ld");
    let emulation = match target {
        Target::I386 => "elf_i386",
        Target::X86_64 => "elf_x86_64",
        Target::Aarch64 => unreachable!("aarch64 does not use native .exe.so relocatable linking"),
    };
    ld.args(["-m", emulation, "-r"]);
    ld
}

pub(crate) fn extract_entry(dir: &Path, archive: &Path, selection: Selection) -> Result<()> {
    let object = dir.join("entry.o");
    let mut ld = relocatable(selection.arch());
    ld.args(["-u", "main"]);
    if selection.is_dual() {
        ld.args([
            "-u",
            "winelib_dual_select",
            "-u",
            "__wine_unix_call_wow64_funcs",
        ]);
    }
    // Inspect the archive before extracting main: the marker can be in
    // another codegen unit, including an unexpected marker in native mode.
    if selection.check_artifact(archive)? {
        ld.arg("-u").arg(selection.marker());
    }
    check(ld.arg("-o").arg(&object).arg(archive))
}

pub fn package(
    dir: &Path,
    exe: &str,
    archive: &Path,
    app: &Path,
    selection: Selection,
) -> Result<()> {
    extract_entry(dir, archive, selection)?;
    let so = format!("{exe}.so");
    let target = selection.arch();
    let mode = match target {
        Target::I386 => "-m32",
        Target::X86_64 => "-m64",
        Target::Aarch64 => return Err("aarch64 does not use native .exe.so packaging".into()),
    };
    let spec = dir.join("spec.o");
    spec::build_spec(dir, target, &dir.join("entry.o"), &spec, "main")?;
    let mut gcc = Command::new("gcc");
    gcc.current_dir(dir).args([
        mode,
        "-shared",
        "-Wl,-Bsymbolic",
        "-Wl,-z,max-page-size=0x1000",
        "-Wl,-z,defs",
    ]);
    if let Some(base) = selection.base() {
        gcc.arg(format!("-Wl,-Ttext-segment={base:#x}"));
    }
    check(
        gcc.arg(&spec)
            .arg(dir.join("entry.o"))
            .args(["-ldl", "-lpthread", "-lm", "-lrt", "-lutil", "-o"])
            .arg(dir.join(&so)),
    )?;
    soname::fixup_ctors(&dir.join(&so), target)?;
    image::check(&dir.join(&so), selection)?;
    if selection.base().is_some() {
        image::launcher(dir, dir, exe, selection)?;
    } else {
        fs::write(dir.join(exe), wrapper(&so, target))?;
        fs::set_permissions(dir.join(exe), fs::Permissions::from_mode(0o755))?;
    }
    fs::create_dir_all(app)?;
    if app.is_symlink() {
        return Err("refusing to publish into a symlinked app directory".into());
    }
    for f in [&so, exe] {
        fs::rename(dir.join(f), app.join(f))?;
    }
    Ok(())
}

// Unconstrained paired launcher. Only the runtime loader is needed; the
// same explicit overrides, architecture checks and discovery precedence as
// ntdll.h / wine.rs apply, and every explicit override fails closed.
fn wrapper(so: &str, target: Target) -> String {
    let (arch_dir, names, libdir_loaders, root_loaders) = match target {
        Target::X86_64 => (
            "x86_64-unix",
            "wine64 wine",
            r#""$WINE_LIBDIR/$arch_dir/wine" "$WINE_LIBDIR/wine64" "$WINE_LIBDIR/wine""#,
            r#""$root/bin/wine64" "$root/bin/wine" "$root/bin-wow64/wine" "$root/lib/wine/wine64" "$root/lib/wine/wine" "$root/lib64/wine/wine64" "$root/lib64/wine/wine" "$root/lib/x86_64-linux-gnu/wine/wine64" "$root/lib/x86_64-linux-gnu/wine/wine" "$root/lib/wine/x86_64-unix/wine" "$root/lib64/wine/x86_64-unix/wine" "$root/lib/x86_64-linux-gnu/wine/x86_64-unix/wine""#,
        ),
        Target::I386 => (
            "i386-unix",
            "wine",
            r#""$WINE_LIBDIR/$arch_dir/wine" "$WINE_LIBDIR/wine""#,
            r#""$root/bin/wine" "$root/lib/wine/wine" "$root/lib32/wine/wine" "$root/lib/i386-linux-gnu/wine/wine" "$root/lib/wine/i386-unix/wine" "$root/lib32/wine/i386-unix/wine" "$root/lib/i386-linux-gnu/wine/i386-unix/wine""#,
        ),
        Target::Aarch64 => unreachable!("aarch64 does not use native .exe.so wrappers"),
    };
    let ntdll_subdirs = match target {
        Target::X86_64 => "lib/wine lib64/wine lib/x86_64-linux-gnu/wine",
        Target::I386 => "lib/wine lib32/wine lib/i386-linux-gnu/wine",
        Target::Aarch64 => unreachable!("aarch64 does not use native .exe.so wrappers"),
    };
    format!(
        r#"#!/bin/sh
# Start the Winelib application "{so}" with a runtime Wine loader.
appdir=$(cd "$(dirname "$0")" && pwd)
app="$appdir/{so}"
arch_dir="{arch_dir}"
fail() {{ printf 'winelib: %s\n' "$*" >&2; exit 1; }}
[ -f "$app" ] || fail "missing $app"

strip_suffix() {{
    dir=${{1%/}}
    [ -n "$dir" ] || dir=/
    for suf in "/lib/wine/$arch_dir" "/lib64/wine/$arch_dir" "/lib32/wine/$arch_dir" \
            "/lib/x86_64-linux-gnu/wine/$arch_dir" "/lib/i386-linux-gnu/wine/$arch_dir" \
            "/lib/x86_64-linux-gnu/wine" "/lib/i386-linux-gnu/wine" \
            "/lib/wine" "/lib64/wine" "/lib32/wine" "/bin-wow64" "/bin"; do
        case "$dir" in
            *"$suf")
                r=${{dir%"$suf"}}
                r=${{r%/}}
                printf '%s\n' "${{r:-/}}"
                return 0
                ;;
        esac
    done
    return 1
}}

root_has_ntdll() {{
    for sub in {ntdll_subdirs}; do
        if [ -f "${{1%/}}/$sub/$arch_dir/ntdll.so" ]; then return 0; fi
    done
    return 1
}}

loader_matches() {{
    cand=$1
    [ -f "$cand" ] && [ -x "$cand" ] || return 1
    real=$(readlink -f "$cand" 2>/dev/null || true)
    if [ -n "$real" ]; then
        r=$(strip_suffix "${{real%/*}}" || true)
        if [ -n "$r" ] && root_has_ntdll "$r"; then return 0; fi
    fi
    case "$cand" in
        */*)
            r=$(strip_suffix "${{cand%/*}}" || true)
            if [ -n "$r" ] && root_has_ntdll "$r"; then return 0; fi
            ;;
    esac
    return 1
}}

if [ -n "${{WINE_LIBDIR+x}}" ]; then
    [ -n "$WINE_LIBDIR" ] || fail "WINE_LIBDIR is empty"
    [ -f "$WINE_LIBDIR/$arch_dir/ntdll.so" ] || fail "WINE_LIBDIR=$WINE_LIBDIR has no $arch_dir/ntdll.so"
    for loader in {libdir_loaders}; do
        if [ -f "$loader" ] && [ -x "$loader" ]; then exec "$loader" "$app" "$@"; fi
    done
    if [ -n "${{WINELIB_WINE_ROOT:-}}" ]; then
        root=$WINELIB_WINE_ROOT
    else
        root=$(strip_suffix "$WINE_LIBDIR" || true)
        [ -n "$root" ] || fail "cannot derive Wine prefix from WINE_LIBDIR=$WINE_LIBDIR (set WINELIB_WINE_ROOT)"
    fi
    for loader in {root_loaders}; do
        if [ -f "$loader" ] && [ -x "$loader" ]; then exec "$loader" "$app" "$@"; fi
    done
    fail "no loader found for WINE_LIBDIR=$WINE_LIBDIR"
elif [ -n "${{WINELIB_WINE_ROOT+x}}" ]; then
    [ -n "$WINELIB_WINE_ROOT" ] || fail "WINELIB_WINE_ROOT is empty"
    root=$WINELIB_WINE_ROOT
    root_has_ntdll "$root" || fail "WINELIB_WINE_ROOT=$root has no $arch_dir/ntdll.so"
    for loader in {root_loaders}; do
        if [ -f "$loader" ] && [ -x "$loader" ]; then exec "$loader" "$app" "$@"; fi
    done
    fail "no loader found under WINELIB_WINE_ROOT=$root"
elif [ -n "${{WINELOADER+x}}" ]; then
    [ -n "$WINELOADER" ] || fail "WINELOADER is empty"
    case "$WINELOADER" in
        */*)
            if loader_matches "$WINELOADER"; then exec "$WINELOADER" "$app" "$@"; fi
            ;;
    esac
    fail "WINELOADER=$WINELOADER does not belong to a Wine installation with $arch_dir/ntdll.so"
else
    # Per-directory lookup so a prepended Wine directory wins over later ones.
    set -f
    oldifs=$IFS
    IFS=:
    for dir in ${{PATH:-}}; do
        IFS=$oldifs
        [ -n "$dir" ] || continue
        for name in {names}; do
            if loader_matches "$dir/$name"; then exec "$dir/$name" "$app" "$@"; fi
        done
    done
    IFS=$oldifs
    set +f
    for root in /opt/wine-devel /opt/wine-staging /opt/wine-stable /usr; do
        if root_has_ntdll "$root"; then
            for loader in {root_loaders}; do
                if [ -f "$loader" ] && [ -x "$loader" ]; then exec "$loader" "$app" "$@"; fi
            done
        fi
    done
    fail "no Wine loader with $arch_dir/ntdll.so found; set WINE_LIBDIR, WINELIB_WINE_ROOT or WINELOADER"
fi
"#
    )
}
