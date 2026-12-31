//! Package one ELF64 application supporting both Win64 and WoW64 startup.
use crate::{
    check, image, link, manifest,
    selection::Selection,
    wine::{self, Wine},
    wow64, Result,
};
use std::{
    fs,
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::{Path, PathBuf},
    process::Command,
};
use winelib_bindgen::Target;

pub struct Tools {
    selection: Selection,
    unix_crt: PathBuf,
    pe32_crt: Option<PathBuf>,
    ntdll: PathBuf,
}

impl Tools {
    pub fn configure(
        wine: &Wine,
        cmd: &mut Command,
        release: bool,
        selection: Selection,
        single: bool,
    ) -> Result<Self> {
        let lib = wine.unix_libdir();
        let unix = lib.join("x86_64-unix");
        let unix_crt = unix.join("libwinecrt0.a");
        let ntdll = unix.join("ntdll.so");
        let pe32_crt = if lib == wine.root.join("lib64/wine") && !lib.join("i386-windows").is_dir()
        {
            wine.root.join("lib/wine/i386-windows/libwinecrt0.a")
        } else {
            lib.join("i386-windows/libwinecrt0.a")
        };
        for file in [&unix_crt, &ntdll]
            .into_iter()
            .chain((!single).then_some(&pe32_crt))
        {
            if !file.is_file() || !file.canonicalize()?.starts_with(&wine.root) {
                return Err(format!(
                    "missing or foreign dual Wine library {} (check WINE_LIBDIR and WINELIB_WINE_ROOT)",
                    file.display()
                )
                .into());
            }
        }
        wine::check_crt(&wine.root, &unix_crt)?;
        let profile = if release { "release" } else { "dev" };
        cmd.args(["--crate-type", "staticlib", "--config"])
            .arg(format!("profile.{profile}.panic=\"abort\""));
        Ok(Self {
            selection,
            unix_crt: unix_crt.canonicalize()?,
            pe32_crt: (!single).then(|| pe32_crt.canonicalize()).transpose()?,
            ntdll: ntdll.canonicalize()?,
        })
    }

    pub fn package(
        &self,
        stage: &Path,
        name: &str,
        archive: &Path,
        out: Option<&Path>,
        options: &wow64::Options,
        wine: &Wine,
    ) -> Result<()> {
        let generated = out
            .ok_or("dual target requires a build.rs using app()")?
            .join("winelib");
        if !generated.join("bridge.h").is_file() {
            return Err("missing generated WoW64 bridge; call app().write() in build.rs".into());
        }
        let libs = fs::read_to_string(generated.join("bridge.libs"))?;
        for flag in libs.lines() {
            if !flag.strip_prefix("-l").is_some_and(|lib| {
                !lib.is_empty() && lib.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }) {
                return Err(format!("invalid PE32 import flag {flag:?}").into());
            }
        }

        let app = stage.join("app");
        let pe = app.join("i386-windows");
        if self.pe32_crt.is_some() || !options.dlls.is_empty() {
            fs::create_dir_all(&pe)?;
        }
        for dll in &options.dlls {
            fs::copy(dll, pe.join(dll.file_name().unwrap()))?;
        }
        fs::write(stage.join("bridge.c"), include_str!("wow64/bridge.c"))?;
        fs::write(stage.join("main.c"), include_str!("wow64/main.c"))?;

        link::extract_entry(stage, archive, self.selection)?;
        let spec = stage.join("spec.o");
        link::build_spec(
            stage,
            Target::X86_64,
            &spec,
            &self.unix_crt,
            Command::new(&wine.winebuild)
                .args([
                    "-m64",
                    "--cc-cmd=gcc -m64",
                    "--ld-cmd=ld",
                    "-fPIC",
                    "--exe",
                    "-o",
                ])
                .arg(&spec)
                .arg("-F")
                .arg(format!("{name}.exe"))
                .args(["--subsystem", "console:6.0"]),
        )?;
        check(Command::new("objcopy").current_dir(stage).args([
            "--redefine-sym",
            "main=winelib_rust_main",
            "entry.o",
            "rust.o",
        ]))?;

        let cc = || {
            let mut cmd = Command::new("i686-w64-mingw32-gcc");
            cmd.current_dir(stage)
                .arg(format!("-DWINELIB_LAA={}", u8::from(self.selection.laa)))
                .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]);
            cmd
        };
        let laa = if self.selection.laa {
            "-Wl,--large-address-aware"
        } else {
            "-Wl,--disable-large-address-aware"
        };

        if let Some(pe32_crt) = &self.pe32_crt {
            self.package_bundle(
                stage, &app, &pe, name, &generated, &libs, pe32_crt, cc, laa, wine,
            )
        } else {
            self.package_single(stage, &app, name, &generated, &libs, cc, laa)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn package_bundle(
        &self,
        stage: &Path,
        app: &Path,
        pe: &Path,
        name: &str,
        generated: &Path,
        libs: &str,
        pe32_crt: &Path,
        cc: impl Fn() -> Command,
        laa: &str,
        wine: &Wine,
    ) -> Result<()> {
        // Rename Wine CRT's main call in spec.o to winelib_rust_main so it never
        // interposes onto app/launch's Linux main().
        check(Command::new("objcopy").current_dir(stage).args([
            "--redefine-sym",
            "main=winelib_rust_main",
            "spec.o",
            "native.o",
        ]))?;

        let exe = format!("{name}.exe");
        let exe_so = format!("{exe}.so");
        let so = app.join(&exe_so);
        let mut gcc = Command::new("gcc");
        gcc.current_dir(stage).args([
            "-m64",
            "-shared",
            "-Wl,-Bsymbolic",
            "-Wl,-z,max-page-size=0x1000",
            "-Wl,-z,relro,-z,now,-z,defs",
        ]);
        if let Some(base) = self.selection.base() {
            gcc.arg(format!("-Wl,-Ttext-segment={base:#x}"));
        }
        check(
            gcc.args([
                "native.o",
                "rust.o",
                "-ldl",
                "-lpthread",
                "-lm",
                "-lrt",
                "-lutil",
                "-o",
            ])
            .arg(&so),
        )?;
        image::check(&so, self.selection)?;
        manifest::generate(&so, stage)?;

        let unix = app.join("x86_64-unix");
        fs::create_dir(&unix)?;
        symlink(format!("../{exe_so}"), unix.join("winelib_bridge.so"))?;

        let bridge = pe.join("winelib_bridge.dll");
        check(
            cc().arg("-I")
                .arg(generated)
                .args(["-shared", "bridge.c"])
                .arg(pe32_crt)
                .arg("-lntdll")
                .args(libs.lines())
                .args(["-Wl,--out-implib,bridge.a", "-o"])
                .arg(&bridge),
        )?;
        check(Command::new(&wine.winebuild).arg("--builtin").arg(&bridge))?;
        check(
            cc().args([laa, "main.c", "bridge.a", "-o"])
                .arg(pe.join(&exe)),
        )?;
        wow64::check_exe(&pe.join(&exe), self.selection.laa)?;

        if self.selection.base().is_some() {
            image::launcher(stage, app, &exe, self.selection, wine)?;
        } else {
            fs::write(stage.join("dual_launch.c"), include_str!("dual/launch.c"))?;
            check(
                Command::new("cc")
                    .current_dir(stage)
                    .args([
                        "-m64",
                        "-std=c11",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-O2",
                        "-fPIE",
                        "-pie",
                        "-Wl,-z,relro,-z,now,-z,defs",
                    ])
                    .arg(format!(
                        "-DDEFAULT_NTDLL={}",
                        image::c_string(self.ntdll.as_os_str().as_bytes())
                    ))
                    .arg(format!(
                        "-DAPP_SO_NAME={}",
                        image::c_string(exe_so.as_bytes())
                    ))
                    .arg(format!(
                        "-DAPP_PE_NAME={}",
                        image::c_string(format!("i386-windows/{exe}").as_bytes())
                    ))
                    .args(["dual_launch.c", "-ldl", "-o"])
                    .arg(app.join("launch")),
            )?;
        }
        fs::write(
            app.join(".winelib-files"),
            wow64::dual_inventory(app, &exe_so)?,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn package_single(
        &self,
        stage: &Path,
        app: &Path,
        name: &str,
        generated: &Path,
        libs: &str,
        cc: impl Fn() -> Command,
        laa: &str,
    ) -> Result<()> {
        check(Command::new("objcopy").current_dir(stage).args([
            "--globalize-symbol=__wine_spec_pe_header",
            "--redefine-sym",
            "main=winelib_crt_main",
            "spec.o",
            "native.o",
        ]))?;

        fs::write(stage.join("host.c"), include_str!("dual/host.c"))?;
        fs::write(stage.join("boot.c"), include_str!("wow64/boot.c"))?;
        fs::write(stage.join("boot.h"), include_str!("wow64/boot.h"))?;
        fs::write(stage.join("guest.S"), include_str!("wow64/guest.S"))?;
        fs::write(stage.join("name.ld"), include_str!("link/name.ld"))?;
        if self.selection.base().is_some() {
            image::single_verifier(stage, self.selection)?;
        }

        let default_ntdll = image::c_string(self.ntdll.as_os_str().as_bytes());
        let link_elf = |out: &Path, offset: usize| -> Result<()> {
            let mut gcc = Command::new("gcc");
            gcc.current_dir(stage)
                .args([
                    "-m64",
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
                .arg(format!("-Wl,-soname,{}", link::soname::PLACEHOLDER))
                .arg(format!("-DTICKET_OFFSET={offset}u"))
                .arg(format!("-DDEFAULT_NTDLL={default_ntdll}"))
                .arg("-DNTDLL_PATH=\"/x86_64-unix/ntdll.so\"");
            if let Some(base) = self.selection.base() {
                gcc.arg(format!("-Wl,-Ttext-segment={base:#x}")).args([
                    "-DCONSTRAINED",
                    "-Wl,--export-dynamic-symbol=winelib_verify_image_v3",
                    "verify.c",
                    "-lcrypto",
                ]);
            }
            check(
                gcc.args([
                    "host.c",
                    "guest.S",
                    "native.o",
                    "rust.o",
                    "-ldl",
                    "-lpthread",
                    "-lm",
                    "-lrt",
                    "-lutil",
                    "-o",
                ])
                .arg(out),
            )
        };

        let template = stage.join("guest.exe");
        let first = stage.join("discovery");
        fs::write(&template, [])?;
        link_elf(&first, 0)?;
        manifest::generate(&first, stage)?;

        check(
            cc().arg("-DWINELIB_SINGLE")
                .arg("-I")
                .arg(generated)
                .args([laa, "main.c", "bridge.c", "boot.c", "-lntdll"])
                .args(libs.lines())
                .args(["-o", "guest.exe"]),
        )?;
        wow64::check_exe(&template, self.selection.laa)?;
        let offset = wow64::ticket_offset(&fs::read(&template)?)?;

        let output = app.join(format!("{name}.dll"));
        link_elf(&output, offset)?;
        link::soname::finish(&output, Target::X86_64)?;
        image::check_single(&output, self.selection)?;

        let final_dir = stage.join("final");
        fs::create_dir(&final_dir)?;
        manifest::generate(&output, &final_dir)?;
        if fs::read(stage.join("callbacks.h"))? != fs::read(final_dir.join("callbacks.h"))? {
            return Err("WoW64 callback manifest changed after embedding PE32".into());
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn ld_r_preserves_callback_sections_across_multiple_cgus() -> Result<()> {
        let dir = env::temp_dir().join(format!("winelib-dual-ldr-{}", std::process::id()));
        fs::create_dir(&dir)?;
        // Simulate three separate CGUs inside one staticlib archive:
        //   cgu0: entry symbols (main, winelib_dual_select, __wine_unix_call_wow64_funcs)
        //         referencing callback anchor in cgu1 and a user callback in cgu2.
        //   cgu1: callback anchor in winelib_callbacks / winelib_adapters (SHF_GNU_RETAIN).
        //   cgu2: user callback descriptor + adapter in a separate CGU.
        //   cgu3: __winelib_v3_dual_mixed marker in yet another CGU.
        fs::write(
            dir.join("cgu0.s"),
            r#"
.text
.globl main
main:
    lea cb_token(%rip), %rax
    xor %eax, %eax
    ret
.globl winelib_dual_select
winelib_dual_select:
    movl $0, (%rdi)
    xor %eax, %eax
    ret
.globl start_stub
start_stub:
    lea anchor_empty(%rip), %rax
    xor %eax, %eax
    ret
.section .data.rel.ro,"aw",@progbits
.balign 8
.globl __wine_unix_call_wow64_funcs
__wine_unix_call_wow64_funcs:
    .quad start_stub
    .quad start_stub
    .quad start_stub
"#,
        )?;
        fs::write(
            dir.join("cgu1.s"),
            r#"
.section winelib_callbacks,"aR",@progbits
.balign 8
anchor_info:
    .space 48, 0
.section winelib_adapters,"awR",@progbits
.balign 8
.globl anchor_empty
.hidden anchor_empty
anchor_empty:
    .quad anchor_info
    .space 48, 0
    .quad 0
"#,
        )?;
        fs::write(
            dir.join("cgu2.s"),
            r#"
.text
cb_invoke:
    xor %eax, %eax
    ret
.section winelib_callbacks,"aR",@progbits
.balign 8
cb_info:
    .ascii "WCB\x01"
    .byte 0, 1, 0, 0
    .byte 5, 0, 0, 0, 0, 0, 0, 0
    .space 16, 0
    .quad 0x1122334455667788
    .quad 0x8877665544332211
.section winelib_adapters,"awR",@progbits
.balign 8
.globl cb_token
.hidden cb_token
cb_token:
    .quad cb_info
    .ascii "WCB\x01"
    .byte 0, 1, 0, 0
    .byte 5, 0, 0, 0, 0, 0, 0, 0
    .space 16, 0
    .quad 0x1122334455667788
    .quad 0x8877665544332211
    .quad cb_invoke
"#,
        )?;
        fs::write(
            dir.join("cgu3.s"),
            r#"
.section .rodata,"a"
.globl __winelib_v3_dual_mixed
__winelib_v3_dual_mixed:
    .byte 1
"#,
        )?;
        for i in 0..4 {
            check(Command::new("as").current_dir(&dir).args([
                "--64",
                "-o",
                &format!("cgu{i}.o"),
                &format!("cgu{i}.s"),
            ]))?;
        }
        check(Command::new("ar").current_dir(&dir).args([
            "rcs",
            "libdemo.a",
            "cgu0.o",
            "cgu1.o",
            "cgu2.o",
            "cgu3.o",
        ]))?;
        let selection = Selection {
            target: "dual",
            memory: "mixed",
            laa: true,
        };
        link::extract_entry(&dir, &dir.join("libdemo.a"), selection)?;
        check(Command::new("objcopy").current_dir(&dir).args([
            "--redefine-sym",
            "main=winelib_rust_main",
            "entry.o",
            "rust.o",
        ]))?;
        let so = dir.join("demo.exe.so");
        check(
            Command::new("gcc")
                .current_dir(&dir)
                .args(["-m64", "-shared", "-Wl,-z,defs", "rust.o", "-o"])
                .arg(&so),
        )?;
        image::check(&so, selection)?;
        manifest::generate(&so, &dir)?;
        let header = fs::read_to_string(dir.join("callbacks.h"))?;
        assert!(header.contains("0x1122334455667788ULL"), "{header}");
        assert!(header.contains("winelib_cb_1"), "{header}");
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
