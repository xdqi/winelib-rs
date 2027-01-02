//! Package one ELF64 or Mach-O application supporting Win64 + WoW64 (x86-64,
//! or PE64 + PE32 on macOS) or 3-way Win64/ARM64EC + WoW64 + AArch64 (Linux
//! ARM64) startup.
use crate::{
    check, image, link, manifest,
    selection::Selection,
    wow64::{self, PeArch},
    Result,
};
use std::{fs, os::unix::fs::symlink, path::Path, process::Command};
use winelib_bindgen::Target;

pub struct Tools {
    selection: Selection,
    single: bool,
}

fn read_bridge_libs(dir: &Path, label: &str) -> Result<String> {
    if !dir.join("bridge.h").is_file() {
        return Err(format!(
            "missing generated {label} bridge in {}; call app().write() in build.rs",
            dir.display()
        )
        .into());
    }
    let libs = fs::read_to_string(dir.join("bridge.libs"))?;
    for flag in libs.lines() {
        if !flag.strip_prefix("-l").is_some_and(|lib| {
            !lib.is_empty() && lib.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) {
            return Err(format!("invalid {label} import flag {flag:?}").into());
        }
    }
    Ok(libs)
}

fn stage_dlls(app: &Path, dlls: Vec<(&str, std::path::PathBuf)>) -> Result<()> {
    for (subdir, dll) in dlls {
        let dir = app.join(subdir);
        fs::create_dir_all(&dir)?;
        fs::copy(&dll, dir.join(dll.file_name().unwrap()))?;
    }
    Ok(())
}

impl Tools {
    /// Configures `cargo rustc` without consulting any Wine installation.
    pub fn configure(
        cmd: &mut Command,
        release: bool,
        selection: Selection,
        single: bool,
    ) -> Result<Self> {
        let profile = if release { "release" } else { "dev" };
        let macos_dual = selection.is_macos_dual();
        let use_cdylib = (selection.is_arm64_dual() || macos_dual) && !single;
        cmd.args([
            "--crate-type",
            if use_cdylib { "cdylib" } else { "staticlib" },
            "--config",
        ])
        .arg(format!("profile.{profile}.panic=\"abort\""));
        #[cfg(target_os = "macos")]
        if macos_dual && !single {
            if selection.base().is_some() {
                return Err(
                    "macOS --memory low31/low32 requires --single-file (dyld relocates dynamic libraries above 4 GiB)"
                        .into(),
                );
            }
            // Work around an Apple ld bug where `-C strip=debuginfo` (`-Wl,-S`)
            // leaves LC_SYMTAB.stroff 4-byte aligned when nindirectsyms is odd,
            // causing macOS dyld to reject dlopen with "mis-aligned LINKEDIT string pool".
            cmd.arg("--config")
                .arg(format!("profile.{profile}.strip=\"none\""));
        }
        #[cfg(not(target_os = "macos"))]
        if use_cdylib {
            cmd.args(["--", "-C", "link-arg=-Wl,-z,defs,-z,separate-code"]);
            if let Some(base) = selection.base() {
                cmd.arg("-C")
                    .arg(format!("link-arg=-Wl,--image-base={base:#x}"));
            }
        }
        Ok(Self { selection, single })
    }

    pub fn package(
        &self,
        stage: &Path,
        name: &str,
        artifact: &Path,
        out: Option<&Path>,
        options: &wow64::Options,
    ) -> Result<()> {
        let generated = out
            .ok_or("dual target requires a build.rs using app()")?
            .join("winelib");
        if self.selection.is_arm64_dual() {
            return self.package_arm64(stage, name, artifact, &generated, options);
        }
        if self.selection.is_macos_dual() {
            return self.package_macos(stage, name, artifact, &generated, options);
        }
        let libs = read_bridge_libs(&generated, "PE32")?;

        let app = stage.join("app");
        let pe = app.join("i386-windows");
        stage_dlls(&app, options.validate_for_dual_x86_64()?)?;
        if !self.single {
            fs::create_dir_all(&pe)?;
        }
        fs::write(stage.join("bridge.c"), include_str!("wow64/bridge.c"))?;
        fs::write(stage.join("main.c"), include_str!("wow64/main.c"))?;

        link::extract_entry(stage, artifact, self.selection)?;
        check(Command::new("objcopy").current_dir(stage).args([
            "--redefine-sym",
            "main=winelib_rust_main",
            "entry.o",
            "rust.o",
        ]))?;

        let compiler = wow64::mingw32_gcc();
        let cc = || {
            let mut cmd = Command::new(&compiler);
            cmd.current_dir(stage)
                .arg(format!("-DWINELIB_LAA={}", u8::from(self.selection.laa)))
                .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]);
            cmd
        };
        let laa = wow64::i386_laa_flags(&compiler, self.selection.laa);

        if !self.single {
            self.package_bundle(stage, &app, &pe, name, &generated, &libs, cc, laa)
        } else {
            self.package_single(stage, &app, name, &generated, &libs, cc, laa)
        }
    }

    fn package_arm64(
        &self,
        stage: &Path,
        name: &str,
        artifact: &Path,
        generated: &Path,
        options: &wow64::Options,
    ) -> Result<()> {
        let gen_win64 = generated.join("win64");
        let gen_aarch64 = generated.join("aarch64");
        let libs_wow64 = read_bridge_libs(generated, "PE32")?;
        let libs_win64 = read_bridge_libs(&gen_win64, "ARM64EC PE64")?;
        let libs_aarch64 = read_bridge_libs(&gen_aarch64, "aarch64 PE64")?;

        let app = stage.join("app");
        stage_dlls(&app, options.validate_for_dual_arm64()?)?;
        fs::write(stage.join("bridge.c"), include_str!("wow64/bridge.c"))?;
        fs::write(stage.join("main.c"), include_str!("wow64/main.c"))?;

        let sides = [
            (
                PeArch::Arm64Ec,
                gen_win64.as_path(),
                "cb_win64",
                libs_win64.as_str(),
            ),
            (PeArch::I386, generated, "cb_wow64", libs_wow64.as_str()),
            (
                PeArch::Aarch64,
                gen_aarch64.as_path(),
                "cb_aarch64",
                libs_aarch64.as_str(),
            ),
        ];

        if !self.single {
            self.package_arm64_bundle(stage, &app, name, artifact, &sides)
        } else {
            self.package_arm64_single(stage, &app, name, artifact, &sides)
        }
    }

    fn package_macos(
        &self,
        stage: &Path,
        name: &str,
        artifact: &Path,
        generated: &Path,
        options: &wow64::Options,
    ) -> Result<()> {
        let gen_win64 = generated.join("win64");
        let libs_wow64 = read_bridge_libs(generated, "PE32")?;
        let libs_win64 = read_bridge_libs(&gen_win64, "x86_64 PE64")?;

        let app = stage.join("app");
        stage_dlls(&app, options.validate_for_dual_macos()?)?;
        fs::write(stage.join("bridge.c"), include_str!("wow64/bridge.c"))?;
        fs::write(stage.join("main.c"), include_str!("wow64/main.c"))?;

        let sides = [
            (
                PeArch::X86_64,
                gen_win64.as_path(),
                "cb_win64",
                libs_win64.as_str(),
            ),
            (PeArch::I386, generated, "cb_wow64", libs_wow64.as_str()),
        ];

        if !self.single {
            self.package_macos_bundle(stage, &app, name, artifact, &sides)
        } else {
            self.package_macos_single(stage, &app, name, artifact, &sides)
        }
    }

    fn package_macos_bundle(
        &self,
        stage: &Path,
        app: &Path,
        name: &str,
        artifact: &Path,
        sides: &[(PeArch, &Path, &str, &str); 2],
    ) -> Result<()> {
        let exe = format!("{name}.exe");
        let unix = app.join("x86_64-unix");
        fs::create_dir_all(&unix)?;
        let so = unix.join("winelib_bridge.so");
        fs::copy(artifact, &so)?;
        image::check(&so, self.selection)?;

        for &(pe_arch, gen_dir, cb_sub, libs) in sides {
            let cb_dir = stage.join(cb_sub);
            fs::create_dir_all(&cb_dir)?;
            manifest::generate_for(&so, &cb_dir, pe_arch.callback_section())?;

            let pe_dir = app.join(pe_arch.subdir());
            fs::create_dir_all(&pe_dir)?;
            let bridge = pe_dir.join("winelib_bridge.dll");
            let implib = cb_dir.join("bridge.a");
            let compiler = pe_arch.cc();
            let defines = pe_arch.define_flags(self.selection.laa);
            let laa: &[&str] = if pe_arch.is_pe64() {
                &[]
            } else {
                wow64::i386_laa_flags(&compiler, self.selection.laa)
            };
            check(
                Command::new(&compiler)
                    .current_dir(stage)
                    .args(&defines)
                    .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
                    .arg("-I")
                    .arg(&cb_dir)
                    .arg("-I")
                    .arg(gen_dir)
                    .args(["-shared", "bridge.c", "-lntdll"])
                    .args(libs.lines())
                    .arg(format!("-Wl,--out-implib,{}", implib.display()))
                    .arg("-o")
                    .arg(&bridge),
            )?;
            wow64::stamp_builtin(&bridge)?;
            check(
                Command::new(&compiler)
                    .current_dir(stage)
                    .args(&defines)
                    .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
                    .args(laa)
                    .arg("main.c")
                    .arg(&implib)
                    .arg("-o")
                    .arg(pe_dir.join(&exe)),
            )?;
            wow64::check_pe_exe(&pe_dir.join(&exe), pe_arch, self.selection.laa)?;
        }

        fs::write(
            stage.join("dual_launch_macos.c"),
            include_str!("dual/launch_macos.c"),
        )?;
        fs::write(stage.join("ntdll.h"), include_str!("ntdll.h"))?;
        check(
            Command::new("cc")
                .current_dir(stage)
                .args([
                    "-arch",
                    "x86_64",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-O2",
                    // Reserve Wine's low and top-down address windows in the
                    // launcher itself so Wine runs both PE64 and WoW64 in-process
                    // without re-execing the loader.
                    "-Wl,-no_pie",
                    "-Wl,-pagezero_size,0x1000",
                    "-Wl,-segaddr,__TEXT,0x200000000",
                    "-Wl,-segaddr,WINE_RESERVE,0x1000",
                    "-Wl,-segaddr,WINE_TOP_DOWN,0x7ff000000000",
                    "-DDUAL_MACOS",
                ])
                .arg(format!(
                    "-DUNIX_ARCH_DIR={}",
                    image::c_string(b"x86_64-unix")
                ))
                .arg(format!(
                    "-DAPP_SO_NAME={}",
                    image::c_string(b"x86_64-unix/winelib_bridge.so")
                ))
                .arg(format!(
                    "-DAPP_PE_WIN64={}",
                    image::c_string(format!("x86_64-windows/{exe}").as_bytes())
                ))
                .arg(format!(
                    "-DAPP_PE_WOW64={}",
                    image::c_string(format!("i386-windows/{exe}").as_bytes())
                ))
                .args(["dual_launch_macos.c", "-ldl", "-o"])
                .arg(app.join("launch")),
        )?;
        fs::write(
            app.join(".winelib-files"),
            wow64::dual_macos_inventory(app)?,
        )?;
        Ok(())
    }

    fn package_macos_single(
        &self,
        stage: &Path,
        app: &Path,
        name: &str,
        archive: &Path,
        sides: &[(PeArch, &Path, &str, &str); 2],
    ) -> Result<()> {
        fs::write(stage.join("host.c"), include_str!("dual/host_macos.c"))?;
        fs::write(stage.join("ntdll.h"), include_str!("ntdll.h"))?;
        fs::write(stage.join("boot.c"), include_str!("wow64/boot.c"))?;
        fs::write(stage.join("boot.h"), include_str!("wow64/boot.h"))?;
        fs::write(
            stage.join("guest_macos.S"),
            include_str!("dual/guest_macos.S"),
        )?;
        if self.selection.base().is_some() {
            image::single_verifier(stage, self.selection)?;
        }

        let link_macho = |out: &Path, offsets: [usize; 2]| -> Result<()> {
            let mut cc = Command::new("cc");
            cc.current_dir(stage)
                .args([
                    "-arch",
                    "x86_64",
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wl,-no_pie",
                    "-Wl,-pagezero_size,0x1000",
                    "-Wl,-data_const",
                    "-DDUAL_MACOS",
                ])
                .arg(format!(
                    "-DUNIX_ARCH_DIR={}",
                    image::c_string(b"x86_64-unix")
                ))
                .arg(format!("-DTICKET_OFFSET_WIN64={}u", offsets[0]))
                .arg(format!("-DTICKET_OFFSET_WOW64={}u", offsets[1]));
            match self.selection.base() {
                None => {
                    cc.args([
                        "-Wl,-segaddr,__TEXT,0x200000000",
                        "-Wl,-segaddr,WINE_RESERVE,0x1000",
                        "-Wl,-segaddr,WINE_TOP_DOWN,0x7ff000000000",
                    ]);
                }
                Some(0x3100_0000) => {
                    cc.args([
                        "-DCONSTRAINED",
                        "-DWINELIB_LOW31",
                        "-Wl,-segaddr,__TEXT,0x31000000",
                        "-Wl,-segaddr,WINE_RES_LO,0x1000",
                        "-Wl,-segaddr,WINE_RES_HI,0x38000000",
                        "-Wl,-segaddr,WINE_TOP_DOWN,0x7ff000000000",
                        "verify.c",
                    ]);
                }
                Some(0xb100_0000) => {
                    cc.args([
                        "-DCONSTRAINED",
                        "-DWINELIB_LOW32",
                        "-Wl,-segaddr,__TEXT,0xb1000000",
                        "-Wl,-segaddr,WINE_RES_LO,0x1000",
                        "-Wl,-segaddr,WINE_RES_HI,0xb8000000",
                        "-Wl,-segaddr,WINE_TOP_DOWN,0x7ff000000000",
                        "verify.c",
                    ]);
                }
                Some(other) => {
                    return Err(format!("unsupported constrained base address {other:#x}").into());
                }
            }
            check(
                cc.args(["host.c", "guest_macos.S"])
                    .arg(archive)
                    .args(["-lpthread", "-lm", "-o"])
                    .arg(out),
            )
        };

        let guest_names = ["guest_win64.exe", "guest_wow64.exe"];
        for guest in guest_names {
            fs::write(stage.join(guest), [])?;
        }
        let first = stage.join("discovery");
        link_macho(&first, [0, 0])?;

        let mut offsets = [0usize; 2];
        for (idx, &(pe_arch, gen_dir, cb_sub, libs)) in sides.iter().enumerate() {
            let cb_dir = stage.join(cb_sub);
            fs::create_dir_all(&cb_dir)?;
            manifest::generate_for(&first, &cb_dir, pe_arch.callback_section())?;

            let compiler = pe_arch.cc();
            let defines = pe_arch.define_flags(self.selection.laa);
            let laa: &[&str] = if pe_arch.is_pe64() {
                &[]
            } else {
                wow64::i386_laa_flags(&compiler, self.selection.laa)
            };
            let template = stage.join(guest_names[idx]);
            check(
                Command::new(&compiler)
                    .current_dir(stage)
                    .args(&defines)
                    .args([
                        "-std=c11",
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-DWINELIB_SINGLE",
                    ])
                    .arg("-I")
                    .arg(&cb_dir)
                    .arg("-I")
                    .arg(gen_dir)
                    .args(laa)
                    .args(["main.c", "bridge.c", "boot.c", "-lntdll"])
                    .args(libs.lines())
                    .arg("-o")
                    .arg(&template),
            )?;
            wow64::check_pe_exe(&template, pe_arch, self.selection.laa)?;
            offsets[idx] = wow64::ticket_offset(&fs::read(&template)?)?;
        }

        let output = app.join(format!("{name}.dll"));
        link_macho(&output, offsets)?;
        image::check_single(&output, self.selection)?;

        let final_root = stage.join("final");
        fs::create_dir(&final_root)?;
        for &(pe_arch, _, cb_sub, _) in sides {
            let final_cb = final_root.join(cb_sub);
            fs::create_dir(&final_cb)?;
            manifest::generate_for(&output, &final_cb, pe_arch.callback_section())?;
            if fs::read(stage.join(cb_sub).join("callbacks.h"))?
                != fs::read(final_cb.join("callbacks.h"))?
            {
                return Err(format!(
                    "{} callback manifest changed after embedding PEs",
                    pe_arch.label()
                )
                .into());
            }
        }
        Ok(())
    }

    fn package_arm64_bundle(
        &self,
        stage: &Path,
        app: &Path,
        name: &str,
        artifact: &Path,
        sides: &[(PeArch, &Path, &str, &str); 3],
    ) -> Result<()> {
        let exe = format!("{name}.exe");
        let unix = app.join("aarch64-unix");
        fs::create_dir_all(&unix)?;
        let so = unix.join("winelib_bridge.so");
        fs::copy(artifact, &so)?;
        image::check(&so, self.selection)?;
        // Wine on Linux ARM64 rewrites AMD64 builtin lookups to aarch64-windows.
        // Give the ARM64EC bridge its own name so it does not collide with the
        // pure-AArch64 bridge in aarch64-windows/, and symlink its unixlib back
        // to winelib_bridge.so so dlopen reuses the preloaded DSO handle.
        symlink("winelib_bridge.so", unix.join("winelib_bridge_ec.so"))?;

        for &(pe_arch, gen_dir, cb_sub, libs) in sides {
            let cb_dir = stage.join(cb_sub);
            fs::create_dir_all(&cb_dir)?;
            manifest::generate_for(&so, &cb_dir, pe_arch.callback_section())?;

            let pe_dir = app.join(pe_arch.subdir());
            fs::create_dir_all(&pe_dir)?;
            let bridge_name = if pe_arch == PeArch::Arm64Ec {
                "winelib_bridge_ec.dll"
            } else {
                "winelib_bridge.dll"
            };
            let bridge = pe_dir.join(bridge_name);
            let implib = cb_dir.join("bridge.a");
            let compiler = pe_arch.cc();
            let defines = pe_arch.define_flags(self.selection.laa);
            let laa: &[&str] = if pe_arch.is_pe64() {
                &[]
            } else {
                wow64::i386_laa_flags(&compiler, self.selection.laa)
            };
            check(
                Command::new(&compiler)
                    .current_dir(stage)
                    .args(&defines)
                    .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
                    .arg("-I")
                    .arg(&cb_dir)
                    .arg("-I")
                    .arg(gen_dir)
                    .args(["-shared", "bridge.c", "-lntdll"])
                    .args(libs.lines())
                    .arg(format!("-Wl,--out-implib,{}", implib.display()))
                    .arg("-o")
                    .arg(&bridge),
            )?;
            wow64::stamp_builtin(&bridge)?;
            if pe_arch == PeArch::Arm64Ec {
                let builtin_dir = app.join("aarch64-windows");
                fs::create_dir_all(&builtin_dir)?;
                fs::copy(&bridge, builtin_dir.join(bridge_name))?;
            }
            check(
                Command::new(&compiler)
                    .current_dir(stage)
                    .args(&defines)
                    .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"])
                    .args(laa)
                    .arg("main.c")
                    .arg(&implib)
                    .arg("-o")
                    .arg(pe_dir.join(&exe)),
            )?;
            wow64::check_pe_exe(&pe_dir.join(&exe), pe_arch, self.selection.laa)?;
        }

        if self.selection.base().is_some() {
            image::launcher(stage, app, &exe, self.selection)?;
        } else {
            fs::write(stage.join("dual_launch.c"), include_str!("dual/launch.c"))?;
            fs::write(stage.join("ntdll.h"), include_str!("ntdll.h"))?;
            check(
                Command::new(self.selection.host_cc())
                    .current_dir(stage)
                    .args([
                        "-std=c11",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-O2",
                        "-fPIE",
                        "-pie",
                        "-Wl,-z,relro,-z,now,-z,defs",
                        "-DDUAL_ARM64",
                    ])
                    .arg(format!(
                        "-DUNIX_ARCH_DIR={}",
                        image::c_string(b"aarch64-unix")
                    ))
                    .arg(format!(
                        "-DAPP_SO_NAME={}",
                        image::c_string(b"aarch64-unix/winelib_bridge.so")
                    ))
                    .arg(format!(
                        "-DAPP_PE_WIN64={}",
                        image::c_string(format!("x86_64-windows/{exe}").as_bytes())
                    ))
                    .arg(format!(
                        "-DAPP_PE_WOW64={}",
                        image::c_string(format!("i386-windows/{exe}").as_bytes())
                    ))
                    .arg(format!(
                        "-DAPP_PE_AARCH64={}",
                        image::c_string(format!("aarch64-windows/{exe}").as_bytes())
                    ))
                    .args(["dual_launch.c", "-ldl", "-o"])
                    .arg(app.join("launch")),
            )?;
        }
        fs::write(
            app.join(".winelib-files"),
            wow64::dual_arm64_inventory(app)?,
        )?;
        Ok(())
    }

    fn package_arm64_single(
        &self,
        stage: &Path,
        app: &Path,
        name: &str,
        archive: &Path,
        sides: &[(PeArch, &Path, &str, &str); 3],
    ) -> Result<()> {
        fs::write(stage.join("host.c"), include_str!("dual/host.c"))?;
        fs::write(stage.join("ntdll.h"), include_str!("ntdll.h"))?;
        fs::write(stage.join("boot.c"), include_str!("wow64/boot.c"))?;
        fs::write(stage.join("boot.h"), include_str!("wow64/boot.h"))?;
        fs::write(
            stage.join("guest_arm64.S"),
            include_str!("dual/guest_arm64.S"),
        )?;
        if self.selection.base().is_some() {
            image::single_verifier(stage, self.selection)?;
        }

        let link_elf = |out: &Path, offsets: [usize; 3]| -> Result<()> {
            let mut cc = Command::new(self.selection.host_cc());
            cc.current_dir(stage)
                .args([
                    "-std=c11",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fPIE",
                    "-pie",
                    "-Wl,-z,relro,-z,now,-z,defs,-z,separate-code",
                    "-DDUAL_ARM64",
                ])
                .arg(format!(
                    "-DUNIX_ARCH_DIR={}",
                    image::c_string(b"aarch64-unix")
                ))
                .arg(format!("-DTICKET_OFFSET_WIN64={}u", offsets[0]))
                .arg(format!("-DTICKET_OFFSET_WOW64={}u", offsets[1]))
                .arg(format!("-DTICKET_OFFSET_AARCH64={}u", offsets[2]));
            if let Some(base) = self.selection.base() {
                cc.arg(format!("-Wl,-Ttext-segment={base:#x}")).args([
                    "-DCONSTRAINED",
                    "-DWINELIB_BUILTIN_SHA256",
                    "-Wl,--export-dynamic-symbol=winelib_verify_image_v3",
                    "verify.c",
                ]);
            }
            check(
                cc.args(["host.c", "guest_arm64.S"])
                    .arg(archive)
                    .args(["-ldl", "-lpthread", "-lm", "-lrt", "-lutil", "-o"])
                    .arg(out),
            )
        };

        let guest_names = ["guest_win64.exe", "guest_wow64.exe", "guest_aarch64.exe"];
        for guest in guest_names {
            fs::write(stage.join(guest), [])?;
        }
        let first = stage.join("discovery");
        link_elf(&first, [0, 0, 0])?;

        let mut offsets = [0usize; 3];
        for (idx, &(pe_arch, gen_dir, cb_sub, libs)) in sides.iter().enumerate() {
            let cb_dir = stage.join(cb_sub);
            fs::create_dir_all(&cb_dir)?;
            manifest::generate_for(&first, &cb_dir, pe_arch.callback_section())?;

            let compiler = pe_arch.cc();
            let defines = pe_arch.define_flags(self.selection.laa);
            let laa: &[&str] = if pe_arch.is_pe64() {
                &[]
            } else {
                wow64::i386_laa_flags(&compiler, self.selection.laa)
            };
            let template = stage.join(guest_names[idx]);
            check(
                Command::new(&compiler)
                    .current_dir(stage)
                    .args(&defines)
                    .args([
                        "-std=c11",
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-DWINELIB_SINGLE",
                    ])
                    .arg("-I")
                    .arg(&cb_dir)
                    .arg("-I")
                    .arg(gen_dir)
                    .args(laa)
                    .args(["main.c", "bridge.c", "boot.c", "-lntdll"])
                    .args(libs.lines())
                    .arg("-o")
                    .arg(&template),
            )?;
            wow64::check_pe_exe(&template, pe_arch, self.selection.laa)?;
            offsets[idx] = wow64::ticket_offset(&fs::read(&template)?)?;
        }

        let output = app.join(format!("{name}.dll"));
        link_elf(&output, offsets)?;
        image::check_single(&output, self.selection)?;

        let final_root = stage.join("final");
        fs::create_dir(&final_root)?;
        for &(pe_arch, _, cb_sub, _) in sides {
            let final_cb = final_root.join(cb_sub);
            fs::create_dir(&final_cb)?;
            manifest::generate_for(&output, &final_cb, pe_arch.callback_section())?;
            if fs::read(stage.join(cb_sub).join("callbacks.h"))?
                != fs::read(final_cb.join("callbacks.h"))?
            {
                return Err(format!(
                    "{} callback manifest changed after embedding PEs",
                    pe_arch.label()
                )
                .into());
            }
        }
        Ok(())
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
        cc: impl Fn() -> Command,
        laa: &[&str],
    ) -> Result<()> {
        let exe = format!("{name}.exe");
        let exe_so = format!("{exe}.so");
        let so = app.join(&exe_so);
        // The spec's entry point calls the Rust main under its renamed symbol.
        link::build_spec(
            stage,
            Target::X86_64,
            &stage.join("entry.o"),
            &stage.join("native.o"),
            "winelib_rust_main",
        )?;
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
                .args(["-shared", "bridge.c", "-lntdll"])
                .args(libs.lines())
                .args(["-Wl,--out-implib,bridge.a", "-o"])
                .arg(&bridge),
        )?;
        wow64::stamp_builtin(&bridge)?;
        check(
            cc().args(laa)
                .args(["main.c", "bridge.a", "-o"])
                .arg(pe.join(&exe)),
        )?;
        wow64::check_exe(&pe.join(&exe), self.selection.laa)?;

        if self.selection.base().is_some() {
            image::launcher(stage, app, &exe, self.selection)?;
        } else {
            fs::write(stage.join("dual_launch.c"), include_str!("dual/launch.c"))?;
            fs::write(stage.join("ntdll.h"), include_str!("ntdll.h"))?;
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
        laa: &[&str],
    ) -> Result<()> {
        link::build_spec(
            stage,
            Target::X86_64,
            &stage.join("entry.o"),
            &stage.join("native.o"),
            "winelib_crt_main",
        )?;

        fs::write(stage.join("host.c"), include_str!("dual/host.c"))?;
        fs::write(stage.join("ntdll.h"), include_str!("ntdll.h"))?;
        fs::write(stage.join("boot.c"), include_str!("wow64/boot.c"))?;
        fs::write(stage.join("boot.h"), include_str!("wow64/boot.h"))?;
        fs::write(stage.join("guest.S"), include_str!("wow64/guest.S"))?;
        fs::write(stage.join("name.ld"), include_str!("link/name.ld"))?;
        if self.selection.base().is_some() {
            image::single_verifier(stage, self.selection)?;
        }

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
                .arg(format!("-DTICKET_OFFSET={offset}u"));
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
                .args(laa)
                .args(["main.c", "bridge.c", "boot.c", "-lntdll"])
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
    fn x86_dual_stages_same_name_by_machine_before_single_publish() -> Result<()> {
        let dir = env::temp_dir().join(format!("winelib-dual-dll-{}", std::process::id()));
        fs::create_dir(&dir)?;
        let mut options = wow64::Options::default();
        for (src, machine, magic) in [("first", [0x64, 0x86], 2), ("second", [0x4c, 1], 1)] {
            fs::create_dir(dir.join(src))?;
            let path = dir.join(src).join("sample.dll");
            let mut pe = [0u8; 90];
            pe[..2].copy_from_slice(b"MZ");
            pe[60] = 64;
            pe[64..68].copy_from_slice(b"PE\0\0");
            pe[68..70].copy_from_slice(&machine);
            pe[87..].copy_from_slice(&[0x20, 0x0b, magic]);
            fs::write(&path, pe)?;
            options.dlls.push(path);
        }
        let stage = dir.join("stage");
        let app = stage.join("app");
        stage_dlls(&app, options.validate_for_dual_x86_64()?)?;
        fs::write(app.join("demo.dll"), "host")?;
        let single = dir.join("single");
        wow64::publish_single(&stage, &single, "demo")?;
        for (src, subdir) in options.dlls.iter().zip(["x86_64-windows", "i386-windows"]) {
            assert_eq!(
                fs::read(src)?,
                fs::read(single.join("app").join(subdir).join("sample.dll"))?
            );
        }
        let duplicate = dir.join("SAMPLE.DLL");
        fs::copy(&options.dlls[0], &duplicate)?;
        options.dlls.push(duplicate);
        assert!(options.validate_for_dual_x86_64().is_err());
        fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn ld_r_preserves_callback_sections_across_multiple_cgus() -> Result<()> {
        let dir = env::temp_dir().join(format!("winelib-dual-ldr-{}", std::process::id()));
        fs::create_dir(&dir)?;
        // Simulate three separate CGUs inside one staticlib archive:
        //   cgu0: entry symbols (main, winelib_dual_select, __wine_unix_call_wow64_funcs)
        //         referencing callback anchor in cgu1 and a user callback in cgu2.
        //   cgu1: callback anchor in winelib_cb / winelib_ad (SHF_GNU_RETAIN).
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
.section winelib_cb,"aR",@progbits
.balign 8
anchor_info:
    .space 48, 0
.section winelib_ad,"awR",@progbits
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
.section winelib_cb,"aR",@progbits
.balign 8
cb_info:
    .ascii "WCB\x01"
    .byte 0, 1, 0, 0
    .byte 5, 0, 0, 0, 0, 0, 0, 0
    .space 16, 0
    .quad 0x1122334455667788
    .quad 0x8877665544332211
.section winelib_ad,"awR",@progbits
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
            host_target: None,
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
