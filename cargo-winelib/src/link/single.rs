//! Link the Wine EXE spec, Unix bootstrap and Rust application into one ELF.
use super::{build_spec, check, extract_entry, image, soname, wine, Result, Selection, Target};
use std::{env, fs, os::unix::ffi::OsStrExt, path::Path, process::Command};

pub fn single(
    dir: &Path,
    name: &str,
    archive: &Path,
    selection: Selection,
    wine: &wine::Wine,
) -> Result<()> {
    let target = selection.arch();
    let (mode, arch) = match target {
        Target::I386 => ("-m32", "i386-unix"),
        Target::X86_64 => ("-m64", "x86_64-unix"),
    };
    // Keep the CRT, import archives and default ntdll together. In split
    // installations unix_libdir() selects the ELF64 tree, even for i386.
    let mut lib = wine.unix_libdir().join(arch);
    if env::var_os("WINE_LIBDIR").is_none() && !lib.is_dir() {
        let multiarch = match target {
            Target::I386 => "lib/i386-linux-gnu/wine",
            Target::X86_64 => "lib/x86_64-linux-gnu/wine",
        };
        if let Some(path) = ["lib/wine", "lib32/wine", "lib64/wine", multiarch]
            .map(|path| wine.root.join(path).join(arch))
            .into_iter()
            .find(|path| path.is_dir())
        {
            lib = path;
        }
    }
    let crt = lib.join("libwinecrt0.a");
    let nt = lib.join("ntdll.so");
    for file in [&crt, &nt] {
        if !file.is_file() || !file.canonicalize()?.starts_with(&wine.root) {
            return Err(format!(
                "missing or foreign native library {} (check WINE_LIBDIR and WINELIB_WINE_ROOT)",
                file.display()
            )
            .into());
        }
    }
    wine::check_crt(&wine.root, &crt)?;

    extract_entry(dir, archive, selection)?;
    let spec = dir.join("spec.o");
    build_spec(
        dir,
        target,
        &spec,
        &crt,
        Command::new(&wine.winebuild)
            .arg(mode)
            .arg(format!("--cc-cmd=gcc {mode}"))
            .args(["--ld-cmd=ld", "-fPIC", "--exe", "-o"])
            .arg(&spec)
            .arg("-F")
            .arg(format!("{name}.exe"))
            .args(["--subsystem", "console:6.0"]),
    )?;
    // Reserve main for Linux. The Wine CRT must enter Rust only after Wine
    // has installed the PE header, resolved imports and run constructors.
    check(Command::new("objcopy").current_dir(dir).args([
        "--redefine-sym",
        "main=winelib_rust_main",
        "entry.o",
        "rust.o",
    ]))?;
    check(Command::new("objcopy").current_dir(dir).args([
        "--globalize-symbol=__wine_spec_pe_header",
        "--redefine-sym",
        "main=winelib_crt_main",
        "spec.o",
        "native.o",
    ]))?;

    fs::write(dir.join("native.c"), include_str!("native.c"))?;
    fs::write(dir.join("name.ld"), include_str!("name.ld"))?;
    let app = dir.join("app").join(format!("{name}.dll"));
    let mut gcc = Command::new("gcc");
    gcc.current_dir(dir)
        .arg(mode)
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,now,-z,defs",
            "-Wl,--export-dynamic-symbol=__wine_spec_nt_header",
            "-Wl,-T,name.ld",
        ])
        .arg(format!("-Wl,-soname,{}", soname::PLACEHOLDER))
        .arg(format!(
            "-DDEFAULT_NTDLL={}",
            image::c_string(nt.canonicalize()?.as_os_str().as_bytes())
        ))
        .arg(format!("-DNTDLL_PATH=\"/{arch}/ntdll.so\""))
        .args(["native.c", "native.o", "rust.o"]);
    if let Some(base) = selection.base() {
        image::single_verifier(dir, selection)?;
        gcc.arg(format!("-Wl,-Ttext-segment={base:#x}")).args([
            "-Wl,--export-dynamic-symbol=winelib_verify_image_v3",
            "-DCONSTRAINED",
            "verify.c",
            "-lcrypto",
        ]);
    }
    check(
        gcc.args(["-ldl", "-lpthread", "-lm", "-lrt", "-lutil", "-o"])
            .arg(&app),
    )?;
    check(Command::new(&wine.winebuild).arg("--fixup-ctors").arg(&app))?;
    soname::finish(&app, target)?;
    image::check_single(&app, selection)
}
