//! Package an ELF64 or Mach-O application with a paired or embedded PE bootstrap.
mod single;
use super::{check, image, selection::Selection, Result};
pub(crate) use single::ticket_offset;
use std::{
    collections::BTreeSet,
    env,
    ffi::OsStr,
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::Command,
};

fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn try_find_mingw_gcc_in(
    name: &str,
    path: Option<&OsStr>,
    extra_bins: &[PathBuf],
) -> Option<PathBuf> {
    if let Some(path) = path {
        for dir in env::split_paths(path) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(name);
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    for dir in extra_bins {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn find_mingw_gcc_in(name: &str, path: Option<&OsStr>, extra_bins: &[PathBuf]) -> PathBuf {
    try_find_mingw_gcc_in(name, path, extra_bins).unwrap_or_else(|| PathBuf::from(name))
}

fn find_mingw_gcc_any_in(
    names: &[&str],
    path: Option<&OsStr>,
    extra_bins: &[PathBuf],
) -> PathBuf {
    for &name in names {
        if let Some(found) = try_find_mingw_gcc_in(name, path, extra_bins) {
            return found;
        }
    }
    PathBuf::from(names[0])
}

fn mingw_extra_bins() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut dirs = Vec::new();
        if let Some(prefix) = env::var_os("MSYS2_CROSS_PREFIX") {
            if !prefix.is_empty() {
                dirs.push(PathBuf::from(prefix).join("bin"));
            }
        }
        dirs.extend([
            PathBuf::from("/opt/msys2-cross/bin"),
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ]);
        dirs
    }
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

pub(crate) fn mingw32_gcc() -> PathBuf {
    find_mingw_gcc_in(
        "i686-w64-mingw32-gcc",
        env::var_os("PATH").as_deref(),
        &mingw_extra_bins(),
    )
}

pub(crate) fn mingw64_gcc() -> PathBuf {
    find_mingw_gcc_any_in(
        &["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32ucrt-gcc"],
        env::var_os("PATH").as_deref(),
        &mingw_extra_bins(),
    )
}

#[derive(Default)]
pub struct Options {
    pub dlls: Vec<PathBuf>,
}

impl Options {
    pub fn validate_for(&self, pe64: bool) -> Result<()> {
        let arch_label = if pe64 { "PE64" } else { "PE32" };
        let mut names = BTreeSet::from(["winelib_bridge.dll".to_owned()]);
        for path in &self.dlls {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or("expected a DLL filename")?;
            if !name.is_ascii()
                || !name.to_ascii_lowercase().ends_with(".dll")
                || name.contains(['/', '\\', ':', '\r', '\n'])
            {
                return Err(format!("invalid {arch_label} DLL name {name:?}").into());
            }
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(format!("duplicate or reserved DLL name {name}").into());
            }
            if !is_dll(path, pe64).map_err(|e| format!("{}: {e}", path.display()))? {
                return Err(if pe64 {
                    format!("expected an x86_64 PE64 DLL: {}", path.display())
                } else {
                    format!("expected an i386 PE32 DLL: {}", path.display())
                }
                .into());
            }
        }
        Ok(())
    }
}

// Reject wrong-bitness inputs before building. This is not a trust check.
fn is_dll(path: &Path, pe64: bool) -> std::io::Result<bool> {
    Ok(pe_characteristics_for(path, pe64)?.is_some_and(|flags| flags & 0x2000 != 0))
}

fn pe_characteristics_for(path: &Path, pe64: bool) -> std::io::Result<Option<u16>> {
    let mut file = fs::File::open(path)?;
    let mut dos = [0; 64];
    if !file.metadata()?.is_file() || file.read(&mut dos)? != dos.len() || &dos[..2] != b"MZ" {
        return Ok(None);
    }
    let offset = u32::from_le_bytes(dos[60..].try_into().unwrap());
    file.seek(SeekFrom::Start(offset.into()))?;
    let mut pe = [0; 26];
    let (machine, magic) = if pe64 {
        (b"\x64\x86", [0x0b, 0x02])
    } else {
        (b"\x4c\x01", [0x0b, 0x01])
    };
    Ok((file.read(&mut pe)? == pe.len()
        && &pe[..4] == b"PE\0\0"
        && &pe[4..6] == machine
        && pe[24..] == magic)
        .then(|| u16::from_le_bytes([pe[22], pe[23]])))
}

pub(crate) fn check_exe(path: &Path, laa: bool) -> Result<()> {
    let flags = pe_characteristics_for(path, false)?.ok_or("invalid PE32 launcher")?;
    if flags & 0x2002 != 2 || (flags & 0x20 != 0) != laa {
        return Err(
            format!("PE32 launcher characteristics {flags:#x} conflict with LAA={laa}").into(),
        );
    }
    Ok(())
}

pub(crate) fn check_pe64_exe(path: &Path) -> Result<()> {
    let flags = pe_characteristics_for(path, true)?.ok_or("invalid PE64 launcher")?;
    if flags & 0x2002 != 2 {
        return Err(format!("invalid PE64 launcher characteristics {flags:#x}").into());
    }
    Ok(())
}

// Wine's loader recognizes a PE module as its own builtin by the 32-byte
// marker the DOS header reserves at file offset 64 (between e_res and the
// start of the code Wine's CRT0 keeps there). Replaces `winebuild --builtin`.
const BUILTIN_MARK: [u8; 32] = *b"Wine builtin DLL\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

pub(crate) fn stamp_builtin(path: &Path) -> Result<()> {
    let mut pe = fs::read(path)?;
    if pe.len() < 96 || &pe[..2] != b"MZ" {
        return Err(format!("expected a PE image: {}", path.display()).into());
    }
    let e_lfanew = u32::from_le_bytes(pe[60..64].try_into().unwrap());
    // The stamp must not spill into the PE signature or headers.
    if e_lfanew < 96 {
        return Err(format!("PE header at {e_lfanew:#x} overlaps the builtin marker").into());
    }
    if usize::try_from(e_lfanew)? > pe.len() {
        return Err("PE header offset beyond end of file".into());
    }
    pe[64..96].copy_from_slice(&BUILTIN_MARK);
    fs::write(path, pe)?;
    Ok(())
}

pub struct Tools {
    selection: Selection,
    single: bool,
    pe64: bool,
}

impl Tools {
    /// Configures `cargo rustc`. No Wine installation is consulted: the
    /// paired cdylib resolves `ntdll.so` at runtime through `RTLD_NOLOAD`.
    pub fn configure(
        cmd: &mut Command,
        release: bool,
        selection: Selection,
        single: bool,
        pe64: bool,
    ) -> Result<Self> {
        let profile = if release { "release" } else { "dev" };
        cmd.args([
            "--crate-type",
            if single { "staticlib" } else { "cdylib" },
            "--config",
        ])
        .arg(format!("profile.{profile}.panic=\"abort\""));
        #[cfg(target_os = "macos")]
        if !single {
            if selection.base().is_some() {
                return Err(
                    "macOS --memory low31/low32 requires --single-elf (dyld relocates dynamic libraries above 4 GiB)"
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
        if !single {
            cmd.args(["--", "-C", "link-arg=-Wl,-z,defs"]);
            if let Some(base) = selection.base() {
                cmd.arg("-C")
                    .arg(format!("link-arg=-Wl,--image-base={base:#x}"));
            }
        }
        Ok(Self {
            selection,
            single,
            pe64,
        })
    }

    pub fn package(
        &self,
        stage: &Path,
        name: &str,
        artifact: &Path,
        out: Option<&Path>,
        options: &Options,
    ) -> Result<()> {
        let generated = out
            .ok_or(if self.pe64 {
                "macOS PE64 requires a build.rs using winelib-bindgen"
            } else {
                "WoW64 requires a build.rs using wow64_app()"
            })?
            .join("winelib");
        if !generated.join("bridge.h").is_file() {
            return Err(if self.pe64 {
                "missing generated PE64 bridge; call builder().write() or app().write() in build.rs"
            } else {
                "missing generated WoW64 bridge; call wow64_app().write() in build.rs"
            }
            .into());
        }
        let libs = fs::read_to_string(generated.join("bridge.libs"))?;
        for flag in libs.lines() {
            if !flag.strip_prefix("-l").is_some_and(|lib| {
                !lib.is_empty() && lib.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            }) {
                return Err(format!(
                    "invalid {} import flag {flag:?}",
                    if self.pe64 { "PE64" } else { "PE32" }
                )
                .into());
            }
        }
        let app = stage.join("app");
        let pe = app.join(if self.pe64 {
            "x86_64-windows"
        } else {
            "i386-windows"
        });
        let unix = app.join("x86_64-unix");
        if !self.single || !options.dlls.is_empty() {
            fs::create_dir_all(&pe)?;
        }
        for dll in &options.dlls {
            fs::copy(dll, pe.join(dll.file_name().unwrap()))?;
        }
        fs::write(stage.join("bridge.c"), include_str!("wow64/bridge.c"))?;
        fs::write(stage.join("main.c"), include_str!("wow64/main.c"))?;
        let cc = || {
            let mut cmd = Command::new(if self.pe64 {
                mingw64_gcc()
            } else {
                mingw32_gcc()
            });
            cmd.current_dir(stage);
            if self.pe64 {
                cmd.arg("-DWINELIB_PE64");
            } else {
                cmd.arg(format!("-DWINELIB_LAA={}", u8::from(self.selection.laa)));
            }
            cmd.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]);
            cmd
        };
        let laa: &[&str] = if self.pe64 {
            &[]
        } else if self.selection.laa {
            &["-Wl,--large-address-aware"]
        } else {
            &["-Wl,--disable-large-address-aware"]
        };
        if self.single {
            let mut guest = cc();
            guest
                .arg("-DWINELIB_SINGLE")
                .arg("-I")
                .arg(generated)
                .args(laa)
                .args(["main.c", "bridge.c", "boot.c", "-lntdll"])
                .args(libs.lines())
                .args(["-o", "guest.exe"]);
            return single::package(stage, name, artifact, self.selection, guest, self.pe64);
        }
        let exe = format!("{name}.exe");
        fs::create_dir(&unix)?;
        let so = unix.join("winelib_bridge.so");
        fs::copy(artifact, &so)?;
        image::check(&so, self.selection)?;
        crate::manifest::generate_for(&so, stage, self.pe64)?;
        let bridge = pe.join("winelib_bridge.dll");
        check(
            cc().arg("-I")
                .arg(generated)
                .args(["-shared", "bridge.c", "-lntdll"])
                .args(libs.lines())
                .args(["-Wl,--out-implib,bridge.a", "-o"])
                .arg(&bridge),
        )?;
        stamp_builtin(&bridge)?;
        check(
            cc().args(laa)
                .args(["main.c", "bridge.a", "-o"])
                .arg(pe.join(&exe)),
        )?;
        if self.pe64 {
            check_pe64_exe(&pe.join(&exe))?;
        } else {
            check_exe(&pe.join(&exe), self.selection.laa)?;
        }
        if self.selection.base().is_some() {
            image::launcher(stage, &app, &exe, self.selection)?;
        }
        fs::write(app.join(".winelib-files"), inventory(&app)?)?;
        Ok(())
    }
}

// A successful rebuild must not carry over a DLL omitted from --dll, or
// silently remove files someone added by hand to a previous bundle.
#[derive(Clone, Copy)]
enum Layout<'a> {
    Wow64,
    Single(&'a str),
    Dual(&'a str),
}

fn inventory(app: &Path) -> Result<String> {
    contents(app, Layout::Wow64)
}

pub(crate) fn dual_inventory(app: &Path, exe_so: &str) -> Result<String> {
    contents(app, Layout::Dual(exe_so))
}

fn contents(app: &Path, layout: Layout<'_>) -> Result<String> {
    let single = matches!(layout, Layout::Single(_));
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(app)? {
        let entry = entry?;
        let dir = entry.file_name();
        let kind = entry.file_type()?;
        if !single && dir == ".winelib-files" && kind.is_file() {
            continue;
        }
        match layout {
            Layout::Single(dll) if dir == dll && kind.is_file() => {
                files.insert(format!("{dll}\n"));
                continue;
            }
            Layout::Wow64 if dir == "launch" && kind.is_file() => {
                files.insert("launch\n".into());
                continue;
            }
            Layout::Dual(exe_so) if (dir == "launch" || dir == exe_so) && kind.is_file() => {
                files.insert(format!("{}\n", dir.to_string_lossy()));
                continue;
            }
            _ => {}
        }
        let allowed_pe = dir == "i386-windows"
            || (!matches!(layout, Layout::Dual(_)) && dir == "x86_64-windows");
        if !kind.is_dir() || (!allowed_pe && (single || dir != "x86_64-unix")) {
            return Err(format!("unexpected bundle entry {dir:?}").into());
        }
        if single {
            files.insert(format!("{}/\n", dir.to_string_lossy()));
        }
        for file in fs::read_dir(entry.path())? {
            let file = file?;
            let name = file
                .file_name()
                .into_string()
                .map_err(|_| "invalid bundle filename")?;
            if name.contains('\n') {
                return Err("unexpected bundle entry".into());
            }
            let file_kind = file.file_type()?;
            if let Layout::Dual(exe_so) = layout {
                if dir == "x86_64-unix" {
                    let expected = format!("../{exe_so}");
                    if name != "winelib_bridge.so"
                        || !file_kind.is_symlink()
                        || fs::read_link(file.path())? != Path::new(&expected)
                    {
                        return Err("unexpected dual bridge symlink entry".into());
                    }
                    files.insert(format!("x86_64-unix/{name} -> {expected}\n"));
                    continue;
                }
            }
            if !file_kind.is_file() {
                return Err("unexpected bundle entry".into());
            }
            files.insert(format!("{}/{name}\n", dir.to_string_lossy()));
        }
    }
    Ok(files.into_iter().collect())
}

pub fn publish(stage: &Path, app: &Path) -> Result<()> {
    replace(stage, &stage.join("app"), app, inventory)
}

pub fn publish_dual(stage: &Path, app: &Path, name: &str) -> Result<()> {
    let exe_so = format!("{name}.exe.so");
    replace(stage, &stage.join("app"), app, |dir| {
        dual_inventory(dir, &exe_so)
    })
}

// Publish the inventory atomically with the directory, outside the payload.
// Without additional DLLs the application directory holds exactly one file.
pub fn publish_single(stage: &Path, dest: &Path, name: &str) -> Result<()> {
    let exe = format!("{name}.dll");
    let next = stage.join("single");
    fs::create_dir(&next)?;
    fs::rename(stage.join("app"), next.join("app"))?;
    fs::write(
        next.join(".winelib-files"),
        contents(&next.join("app"), Layout::Single(&exe))?,
    )?;
    replace(stage, &next, dest, |dir| {
        if fs::read_dir(dir)?.count() != 2 || dir.join("app").is_symlink() {
            return Err("refusing to replace modified single-ELF directory".into());
        }
        contents(&dir.join("app"), Layout::Single(&exe))
    })
}

fn replace(
    stage: &Path,
    next: &Path,
    app: &Path,
    list: impl Fn(&Path) -> Result<String>,
) -> Result<()> {
    let previous = stage.join("previous");
    if app.try_exists()? {
        let record = app.join(".winelib-files");
        if app.is_symlink() || record.is_symlink() || list(app)? != fs::read_to_string(record)? {
            return Err(format!("refusing to replace modified bundle {}", app.display()).into());
        }
        fs::rename(app, &previous)?;
    }
    if let Err(error) = fs::rename(next, app) {
        if previous.exists() {
            fs::rename(previous, app)?;
        }
        return Err(error.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn pe_image(e_lfanew: u32) -> Vec<u8> {
        let mut pe = vec![0u8; 512];
        pe[..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&e_lfanew.to_le_bytes());
        if let Some(end) = (e_lfanew as usize).checked_add(4) {
            if end <= pe.len() {
                pe[e_lfanew as usize..end].copy_from_slice(b"PE\0\0");
            }
        }
        pe
    }

    #[test]
    fn builtin_stamp_fills_the_dos_reserved_area_only() {
        let dir = env::temp_dir().join(format!("winelib-stamp-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("bridge.dll");
        fs::write(&path, pe_image(128)).unwrap();
        stamp_builtin(&path).unwrap();
        let pe = fs::read(&path).unwrap();
        assert_eq!(&pe[64..96], &BUILTIN_MARK[..]);
        assert_eq!(&pe[128..132], b"PE\0\0");
        assert_eq!(&pe[..2], b"MZ");
        assert!(pe[2..60].iter().all(|&b| b == 0));
        assert!(pe[96..128].iter().all(|&b| b == 0));
        // Re-stamping is idempotent.
        stamp_builtin(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), pe);

        fs::write(&path, b"MZ" as &[u8]).unwrap();
        assert!(stamp_builtin(&path).is_err());
        let mut not_pe = pe_image(128);
        not_pe[..2].copy_from_slice(b"ZZ");
        fs::write(&path, &not_pe).unwrap();
        assert!(stamp_builtin(&path)
            .unwrap_err()
            .to_string()
            .contains("expected a PE image"));
        fs::write(&path, pe_image(64)).unwrap();
        assert!(stamp_builtin(&path)
            .unwrap_err()
            .to_string()
            .contains("overlaps"));
        fs::write(&path, pe_image(96)).unwrap();
        stamp_builtin(&path).unwrap();
        assert_eq!(&fs::read(&path).unwrap()[96..100], b"PE\0\0");
        fs::write(&path, pe_image(0xffff_fff0)).unwrap();
        assert!(stamp_builtin(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reject_wrong_bitness_and_conflicting_dll_names() {
        let dir = env::temp_dir().join(format!("winelib-dll-input-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("Sample.dll");
        let mut bytes = [0u8; 90];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[60] = 64;
        bytes[64..70].copy_from_slice(b"PE\0\0\x4c\x01");
        bytes[87..].copy_from_slice(&[0x20, 0x0b, 1]);
        fs::write(&path, bytes).unwrap();
        let mut options = Options {
            dlls: vec![path.clone()],
        };
        options.validate_for(false).unwrap();
        for name in ["sample.DLL", "WINELIB_BRIDGE.dll"] {
            options.dlls.push(dir.join(name));
            assert!(options
                .validate_for(false)
                .unwrap_err()
                .to_string()
                .contains("duplicate or reserved"));
            options.dlls.pop();
        }
        for (index, value) in [(68, 0x64), (87, 0), (89, 2)] {
            let mut bad = bytes;
            bad[index] = value;
            fs::write(&path, bad).unwrap();
            assert!(options
                .validate_for(false)
                .unwrap_err()
                .to_string()
                .contains("expected an i386 PE32 DLL"));
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn single_publish_protects_extra_files_and_keeps_metadata_outside_payload() {
        let dir = env::temp_dir().join(format!("winelib-single-package-{}", std::process::id()));
        let stage = dir.join("link");
        let dest = dir.join("single");
        fs::create_dir(&dir).unwrap();
        fs::create_dir_all(stage.join("app")).unwrap();
        fs::write(stage.join("app/demo.dll"), "first").unwrap();
        publish_single(&stage, &dest, "demo").unwrap();
        let app = dest.join("app");
        assert_eq!(fs::read_dir(&app).unwrap().count(), 1);
        fs::write(app.join("custom.dat"), "keep").unwrap();
        fs::create_dir(stage.join("app")).unwrap();
        fs::write(stage.join("app/demo.dll"), "new").unwrap();
        assert!(publish_single(&stage, &dest, "demo").is_err());
        assert_eq!(fs::read(app.join("demo.dll")).unwrap(), b"first");
        assert_eq!(fs::read(app.join("custom.dat")).unwrap(), b"keep");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_publication_preserves_the_previous_bundle_and_extra_files() {
        let dir = env::temp_dir().join(format!("winelib-package-{}", std::process::id()));
        let stage = dir.join("link");
        let app = dir.join("app");
        fs::create_dir(&dir).unwrap();
        fs::create_dir(&stage).unwrap();
        fs::create_dir_all(app.join("i386-windows")).unwrap();
        let exe = app.join("i386-windows/old.exe");
        fs::write(&exe, "old").unwrap();
        fs::write(app.join(".winelib-files"), inventory(&app).unwrap()).unwrap();
        // No staged replacement: the previous directory must be restored.
        assert!(publish(&stage, &app).is_err());
        assert_eq!(fs::read_to_string(&exe).unwrap(), "old");
        let extra = app.join("i386-windows/custom.dll");
        fs::write(&extra, "keep").unwrap();
        fs::create_dir(stage.join("app")).unwrap();
        assert!(publish(&stage, &app)
            .unwrap_err()
            .to_string()
            .contains("modified bundle"));
        assert_eq!(fs::read_to_string(extra).unwrap(), "keep");
        assert_eq!(fs::read_to_string(exe).unwrap(), "old");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dual_publish_validates_symlink_and_protects_extra_files() {
        use std::os::unix::fs::symlink;
        let dir = env::temp_dir().join(format!("winelib-dual-package-{}", std::process::id()));
        let stage = dir.join("link");
        let app = dir.join("app");
        let make_staged = |tag: &str| {
            let s = stage.join("app");
            fs::create_dir_all(s.join("i386-windows")).unwrap();
            fs::create_dir_all(s.join("x86_64-unix")).unwrap();
            fs::write(s.join("launch"), tag).unwrap();
            fs::write(s.join("demo.exe.so"), tag).unwrap();
            fs::write(s.join("i386-windows/demo.exe"), tag).unwrap();
            fs::write(s.join("i386-windows/winelib_bridge.dll"), tag).unwrap();
            symlink("../demo.exe.so", s.join("x86_64-unix/winelib_bridge.so")).unwrap();
            fs::write(
                s.join(".winelib-files"),
                dual_inventory(&s, "demo.exe.so").unwrap(),
            )
            .unwrap();
        };
        fs::create_dir_all(&stage).unwrap();
        make_staged("v1");
        publish_dual(&stage, &app, "demo").unwrap();
        assert_eq!(fs::read_to_string(app.join("demo.exe.so")).unwrap(), "v1");

        // Unmodified dual bundle can be atomically replaced.
        make_staged("v2");
        publish_dual(&stage, &app, "demo").unwrap();
        assert_eq!(fs::read_to_string(app.join("demo.exe.so")).unwrap(), "v2");
        let _ = fs::remove_dir_all(stage.join("previous"));

        // Tampering with the bridge symlink must fail and preserve the existing bundle.
        fs::remove_file(app.join("x86_64-unix/winelib_bridge.so")).unwrap();
        symlink("../other.exe.so", app.join("x86_64-unix/winelib_bridge.so")).unwrap();
        make_staged("v3");
        assert!(publish_dual(&stage, &app, "demo").is_err());
        assert_eq!(fs::read_to_string(app.join("demo.exe.so")).unwrap(), "v2");
        let _ = fs::remove_dir_all(stage.join("app"));

        // Replacing the symlink with a regular file must also fail.
        fs::remove_file(app.join("x86_64-unix/winelib_bridge.so")).unwrap();
        fs::write(app.join("x86_64-unix/winelib_bridge.so"), "regular").unwrap();
        make_staged("v4");
        assert!(publish_dual(&stage, &app, "demo").is_err());
        assert_eq!(fs::read_to_string(app.join("demo.exe.so")).unwrap(), "v2");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn find_mingw_gcc_prefers_path_then_extra_prefixes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = env::temp_dir().join(format!("winelib-mingw-find-{}", std::process::id()));
        let on_path = dir.join("path_bin");
        let extra1 = dir.join("msys2/bin");
        let extra2 = dir.join("homebrew/bin");
        fs::create_dir_all(&on_path).unwrap();
        fs::create_dir_all(&extra1).unwrap();
        fs::create_dir_all(&extra2).unwrap();

        let mk_exec = |p: &Path| {
            fs::write(p, "").unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        };
        let tool = "i686-w64-mingw32-gcc";
        mk_exec(&extra1.join(tool));
        mk_exec(&extra2.join(tool));

        // Non-executable file on PATH must be skipped in favor of extra1.
        fs::write(on_path.join(tool), "").unwrap();
        let path_val = env::join_paths([Path::new(""), on_path.as_path()]).unwrap();
        let found = find_mingw_gcc_in(tool, Some(&path_val), &[extra1.clone(), extra2.clone()]);
        assert_eq!(found, extra1.join(tool));

        // Executable file on PATH wins over extra prefixes.
        mk_exec(&on_path.join(tool));
        let found = find_mingw_gcc_in(tool, Some(&path_val), &[extra1.clone(), extra2.clone()]);
        assert_eq!(found, on_path.join(tool));

        // Fallback returns bare tool name when nothing exists.
        assert_eq!(
            find_mingw_gcc_in(tool, Some(OsStr::new("")), &[dir.join("missing")]),
            PathBuf::from(tool)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn find_mingw64_gcc_searches_standard_then_ucrt() {
        use std::os::unix::fs::PermissionsExt;

        let dir = env::temp_dir().join(format!("winelib-mingw64-find-{}", std::process::id()));
        let on_path = dir.join("path_bin");
        let extra = dir.join("msys2/bin");
        fs::create_dir_all(&on_path).unwrap();
        fs::create_dir_all(&extra).unwrap();

        let mk_exec = |p: &Path| {
            fs::write(p, "").unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        };
        let names = ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32ucrt-gcc"];
        let path_val = env::join_paths([on_path.as_path()]).unwrap();

        mk_exec(&on_path.join(names[1]));
        assert_eq!(
            find_mingw_gcc_any_in(&names, Some(&path_val), std::slice::from_ref(&extra)),
            on_path.join(names[1])
        );

        mk_exec(&extra.join(names[0]));
        assert_eq!(
            find_mingw_gcc_any_in(&names, Some(&path_val), std::slice::from_ref(&extra)),
            extra.join(names[0])
        );

        assert_eq!(
            find_mingw_gcc_any_in(&names, Some(OsStr::new("")), &[dir.join("missing")]),
            PathBuf::from(names[0])
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validates_pe64_dlls_exes_and_x86_64_windows_bundle_inventory() {
        let dir = env::temp_dir().join(format!("winelib-pe64-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();

        let pe64_dll = dir.join("Sample64.dll");
        let mut dll_bytes = [0u8; 90];
        dll_bytes[0..2].copy_from_slice(b"MZ");
        dll_bytes[60] = 64;
        dll_bytes[64..70].copy_from_slice(b"PE\0\0\x64\x86");
        dll_bytes[86..].copy_from_slice(&[0x22, 0x20, 0x0b, 0x02]);
        fs::write(&pe64_dll, dll_bytes).unwrap();

        let options = Options {
            dlls: vec![pe64_dll.clone()],
        };
        options.validate_for(true).unwrap();
        assert!(options
            .validate_for(false)
            .unwrap_err()
            .to_string()
            .contains("expected an i386 PE32 DLL"));
        assert!(check_pe64_exe(&pe64_dll).is_err());

        let pe64_exe = dir.join("app64.exe");
        let mut exe_bytes = dll_bytes;
        exe_bytes[87] = 0x00;
        for laa in [0x02u8, 0x22] {
            exe_bytes[86] = laa;
            fs::write(&pe64_exe, exe_bytes).unwrap();
            check_pe64_exe(&pe64_exe).unwrap();
        }
        assert!(Options {
            dlls: vec![pe64_exe.clone()],
        }
        .validate_for(true)
        .is_err());

        exe_bytes[68..70].copy_from_slice(b"\x4c\x01");
        exe_bytes[88..90].copy_from_slice(&[0x0b, 0x01]);
        fs::write(&pe64_exe, exe_bytes).unwrap();
        assert!(check_pe64_exe(&pe64_exe).is_err());

        let app = dir.join("app");
        fs::create_dir_all(app.join("x86_64-windows")).unwrap();
        fs::create_dir_all(app.join("x86_64-unix")).unwrap();
        fs::write(app.join("x86_64-windows/demo.exe"), "x").unwrap();
        fs::write(app.join("x86_64-windows/winelib_bridge.dll"), "x").unwrap();
        fs::write(app.join("x86_64-unix/winelib_bridge.so"), "x").unwrap();
        assert_eq!(
            inventory(&app).unwrap(),
            "x86_64-unix/winelib_bridge.so\nx86_64-windows/demo.exe\nx86_64-windows/winelib_bridge.dll\n"
        );
        assert!(dual_inventory(&app, "demo.exe.so").is_err());

        let single_dir = dir.join("single");
        let stage = dir.join("stage");
        fs::create_dir_all(stage.join("app/x86_64-windows")).unwrap();
        fs::write(stage.join("app/demo.dll"), "x").unwrap();
        fs::write(stage.join("app/x86_64-windows/extra.dll"), "x").unwrap();
        publish_single(&stage, &single_dir, "demo").unwrap();
        assert_eq!(
            fs::read_to_string(single_dir.join(".winelib-files")).unwrap(),
            "demo.dll\nx86_64-windows/\nx86_64-windows/extra.dll\n"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
