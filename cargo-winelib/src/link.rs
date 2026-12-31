//! Keep the Unix application out of winebuild's name-based import scan.
use super::{check, image, output, selection::Selection, wine, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fs,
    path::Path,
    process::Command,
};

use winelib_bindgen::Target;

mod single;
pub(crate) mod soname;
pub use single::single;

pub const LINK_DIR: &str = "CARGO_WINELIB_LINK_DIR";

pub fn relocatable(target: Target) -> Command {
    let mut ld = Command::new("ld");
    let emulation = match target {
        Target::I386 => "elf_i386",
        Target::X86_64 => "elf_x86_64",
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
    wine: &wine::Wine,
) -> Result<()> {
    extract_entry(dir, archive, selection)?;
    let so = format!("{exe}.so");
    link(dir, exe, selection.arch(), wine, selection.base())?;
    if !dir.join(exe).is_file() || fs::metadata(dir.join(&so))?.len() == 0 {
        return Err("missing outputs from winegcc".into());
    }
    image::check(&dir.join(&so), selection)?;
    if selection.base().is_some() {
        fs::remove_file(dir.join(exe))?;
        image::launcher(dir, dir, exe, selection, wine)?;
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

fn link(dir: &Path, exe: &str, target: Target, wine: &wine::Wine, base: Option<u64>) -> Result<()> {
    let mode = match target {
        Target::I386 => "-m32",
        Target::X86_64 => "-m64",
    };
    // winegcc locates its own Unix CRT. Do not let any Win32 import archives
    // participate in the final ELF link, even the default ones.
    let mut gcc = Command::new(wine.root.join("bin/winegcc"));
    if let Some(base) = base {
        gcc.arg(format!("-Wl,-Ttext-segment={base:#x}"));
    }
    check(
        gcc.env(wine::ROOT, &wine.root)
            .env("WINEBUILD", &wine.winebuild)
            .args([mode, "-nodefaultlibs", "--winebuild"])
            .arg(env::current_exe()?)
            .arg("-o")
            .arg(dir.join(exe))
            .arg(dir.join("entry.o"))
            .args(["-lwinecrt0", "-ldl", "-lpthread", "-lm", "-lrt", "-lutil"])
            .env(LINK_DIR, dir),
    )
}

fn symbols(file: &Path, which: &str) -> Result<BTreeSet<String>> {
    let bytes = output(Command::new("nm").args(["-g", "-j", which]).arg(file))?;
    Ok(String::from_utf8(bytes)?
        .lines()
        .map(str::to_owned)
        .collect())
}

#[derive(Default)]
struct Imports<'a> {
    by_dll: BTreeMap<&'a str, Vec<&'a str>>,
    aliases: BTreeMap<&'a str, &'a str>,
}

fn imports(symbols: &BTreeSet<String>) -> Result<Imports<'_>> {
    let mut imports = Imports::default();
    for symbol in symbols {
        let Some((dll, export)) = winelib_bindgen::parse_import(symbol)? else {
            continue;
        };
        // Wine emits only one ELF thunk per export name.
        if let Some(other) = imports.aliases.insert(export, symbol) {
            return Err(format!("ambiguous Wine import: {other} and {symbol}").into());
        }
        imports.by_dll.entry(dll).or_default().push(export);
    }
    Ok(imports)
}

// Resolve each group against its own archive, not the first archive that
// provides a matching name. The result is for winebuild's scan only.
fn extract_imports(
    target: Target,
    lib_dir: &Path,
    dll: &str,
    exports: &[&str],
    scan: &Path,
) -> Result<()> {
    let mut ld = relocatable(target);
    ld.arg("-o").arg(scan);
    for export in exports {
        ld.args(["-u", export]);
    }
    check(ld.arg(lib_dir.join(format!("lib{dll}.a"))))?;
    // ld -r succeeds even if an explicitly requested symbol is missing.
    let provided = symbols(scan, "--defined-only")?;
    for &export in exports {
        if !provided.contains(export) {
            return Err(format!("missing Wine import {dll}.dll!{export}").into());
        }
    }
    Ok(())
}

/// Called by winegcc via --winebuild. Only intercept the executable spec,
/// passing other operations (notably --fixup-ctors) through unchanged.
pub fn winebuild(dir: &Path) -> Result<()> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let mut builder = Command::new(env::var_os("WINEBUILD").ok_or("missing WINEBUILD")?);
    builder.env_remove(LINK_DIR);
    if !args.iter().any(|s| s == "--exe") {
        return check(builder.args(args));
    }
    let split = args
        .iter()
        .position(|s| s == "--")
        .ok_or("winegcc: missing input separator")?;
    let opts = &args[..split];
    let target = match (
        opts.iter().any(|s| s == "-m32"),
        opts.iter().any(|s| s == "-m64"),
    ) {
        (true, false) => Target::I386,
        (false, true) => Target::X86_64,
        _ => return Err("winegcc: expected exactly one target bitness".into()),
    };
    let spec = opts
        .windows(2)
        .find(|p| p[0] == "-o")
        .map(|p| Path::new(&p[1]))
        .ok_or("winegcc: missing spec object")?;
    let crt_lib = args[split + 1..]
        .iter()
        .map(Path::new)
        .find(|p| p.ends_with("libwinecrt0.a"))
        .ok_or("winegcc did not locate the Wine Unix CRT archive")?;
    let root = env::var_os(wine::ROOT).ok_or("missing Wine installation prefix")?;
    wine::check_crt(Path::new(&root), crt_lib)?;
    build_spec(dir, target, spec, crt_lib, builder.args(opts))
}

// Both winegcc and the direct ELF link must scan exactly the same inputs.
pub(crate) fn build_spec(
    dir: &Path,
    target: Target,
    spec: &Path,
    crt_lib: &Path,
    builder: &mut Command,
) -> Result<()> {
    let lib_dir = crt_lib.parent().ok_or("missing Wine library directory")?;
    let undefined = symbols(&dir.join("entry.o"), "--undefined-only")?;
    let imports = imports(&undefined)?;

    // Extract the CRT without pulling in its fallback main -> WinMain.
    let crt = dir.join("crt.o");
    check(
        relocatable(target)
            .args(["--wrap=main", "-u", "__wine_spec_exe_entry", "-o"])
            .arg(&crt)
            .arg(crt_lib),
    )?;
    builder.arg("--").arg(&crt);
    for (dll, exports) in imports.by_dll {
        let scan = dir.join(format!("scan-{dll}.o"));
        extract_imports(target, lib_dir, dll, &exports, &scan)?;
        builder.arg(scan);
    }
    // Resolve any additional imports required by Wine's own entry point.
    check(
        builder
            .arg(lib_dir.join("libkernel32.a"))
            .arg(lib_dir.join("libntdll.a")),
    )?;

    // Bind the CRT's own references before renaming shared thunks (e.g.
    // GetCommandLineA). Only ELF symbols change, not the DLL import table.
    let joined = dir.join("wine.o");
    check(
        relocatable(target)
            .arg("-o")
            .arg(&joined)
            .arg(spec)
            .arg(&crt),
    )?;
    let thunks = symbols(spec, "--defined-only")?;
    let mut copy = Command::new("objcopy");
    copy.args(["--redefine-sym", "__wrap_main=main"]);
    for (&export, &alias) in &imports.aliases {
        if !thunks.contains(export) {
            return Err(format!("winebuild did not emit a thunk for {alias}").into());
        }
        copy.arg("--redefine-sym").arg(format!("{export}={alias}"));
    }
    for name in symbols(&crt, "--undefined-only")?.intersection(&thunks) {
        if !imports.aliases.contains_key(name.as_str()) {
            copy.arg("--localize-symbol").arg(name);
        }
    }
    check(copy.arg(joined).arg(spec))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_qualified_references_are_scanned() {
        let symbols = [
            "socket",
            "getsockname",
            "__winelib_ws2_32$socket",
            "__winelib_ws2_32$WSAStartup",
            "__winelib_kernel32$GetCommandLineA",
        ]
        .map(String::from)
        .into();
        let selected = imports(&symbols).unwrap();
        assert_eq!(selected.by_dll.len(), 2);
        assert_eq!(selected.by_dll["ws2_32"], ["WSAStartup", "socket"]);
        assert_eq!(selected.aliases["socket"], "__winelib_ws2_32$socket");
        assert_eq!(selected.aliases.len(), 3);
    }

    #[test]
    fn ambiguous_or_malformed_imports_fail() {
        let both = ["__winelib_one$foo", "__winelib_two$foo"]
            .map(String::from)
            .into();
        assert!(imports(&both).is_err());
        for name in [
            "__winelib_../a$foo",
            "__winelib_$foo",
            "__winelib_a$",
            "__winelib_a$a$b",
        ] {
            assert!(imports(&[name.to_string()].into()).is_err(), "{name}");
        }
    }
}
