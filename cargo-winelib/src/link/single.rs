//! Link the Wine EXE spec, Unix bootstrap and Rust application into one ELF.
use super::{build_spec, check, extract_entry, image, soname, Result, Selection, Target};
use std::{fs, path::Path, process::Command};

pub fn single(dir: &Path, name: &str, archive: &Path, selection: Selection) -> Result<()> {
    let target = selection.arch();
    let mode = match target {
        Target::I386 => "-m32",
        Target::X86_64 => "-m64",
        Target::Aarch64 => return Err("aarch64 does not use native single-ELF linking".into()),
    };

    extract_entry(dir, archive, selection)?;
    let spec = dir.join("native.o");
    build_spec(dir, target, &dir.join("entry.o"), &spec, "winelib_crt_main")?;
    // Reserve main for Linux. The Wine CRT must enter Rust only after Wine
    // has installed the PE header, resolved imports and run constructors.
    check(Command::new("objcopy").current_dir(dir).args([
        "--redefine-sym",
        "main=winelib_rust_main",
        "entry.o",
        "rust.o",
    ]))?;

    fs::write(dir.join("native.c"), include_str!("native.c"))?;
    fs::write(dir.join("ntdll.h"), include_str!("../ntdll.h"))?;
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
            "-Wl,-z,max-page-size=0x1000",
            "-Wl,--export-dynamic-symbol=__wine_spec_nt_header",
            "-Wl,-T,name.ld",
        ])
        .arg(format!("-Wl,-soname,{}", soname::PLACEHOLDER))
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
    soname::fixup_ctors(&app, target)?;
    soname::finish(&app, target)?;
    image::check_single(&app, selection)
}
