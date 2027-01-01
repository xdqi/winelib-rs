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

#[cfg(test)]
fn find_mingw_gcc_in(name: &str, path: Option<&OsStr>, extra_bins: &[PathBuf]) -> PathBuf {
    try_find_mingw_gcc_in(name, path, extra_bins).unwrap_or_else(|| PathBuf::from(name))
}

fn find_mingw_gcc_any_in(names: &[&str], path: Option<&OsStr>, extra_bins: &[PathBuf]) -> PathBuf {
    for &name in names {
        if let Some(found) = try_find_mingw_gcc_in(name, path, extra_bins) {
            return found;
        }
    }
    PathBuf::from(names[0])
}

fn mingw_priority_bins() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(prefix) = env::var_os("LLVM_MINGW_PREFIX") {
        if !prefix.is_empty() {
            dirs.push(PathBuf::from(prefix).join("bin"));
        }
    }
    dirs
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
            PathBuf::from("/opt/llvm-mingw/bin"),
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/local/bin"),
        ]);
        dirs
    }
    #[cfg(not(target_os = "macos"))]
    {
        vec![PathBuf::from("/opt/llvm-mingw/bin")]
    }
}

fn find_mingw_gcc_priority_in(
    names: &[&str],
    priority_bins: &[PathBuf],
    path: Option<&OsStr>,
    extra_bins: &[PathBuf],
) -> PathBuf {
    for &name in names {
        for dir in priority_bins {
            let candidate = dir.join(name);
            if is_executable(&candidate) {
                return candidate;
            }
        }
    }
    find_mingw_gcc_any_in(names, path, extra_bins)
}

pub(crate) fn mingw32_gcc() -> PathBuf {
    find_mingw_gcc_priority_in(
        &["i686-w64-mingw32-gcc"],
        &mingw_priority_bins(),
        env::var_os("PATH").as_deref(),
        &mingw_extra_bins(),
    )
}

pub(crate) fn mingw64_gcc() -> PathBuf {
    find_mingw_gcc_priority_in(
        &["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32ucrt-gcc"],
        &mingw_priority_bins(),
        env::var_os("PATH").as_deref(),
        &mingw_extra_bins(),
    )
}

pub(crate) fn mingw_arm64ec_gcc() -> PathBuf {
    find_mingw_gcc_priority_in(
        &["arm64ec-w64-mingw32-gcc", "arm64ec-w64-mingw32-clang"],
        &mingw_priority_bins(),
        env::var_os("PATH").as_deref(),
        &mingw_extra_bins(),
    )
}

pub(crate) fn mingw_aarch64_gcc() -> PathBuf {
    find_mingw_gcc_priority_in(
        &["aarch64-w64-mingw32-gcc", "aarch64-w64-mingw32-clang"],
        &mingw_priority_bins(),
        env::var_os("PATH").as_deref(),
        &mingw_extra_bins(),
    )
}

/// llvm-mingw's lld defaults to non-LAA for i686 PE32 and rejects
/// `-Wl,--disable-large-address-aware`. Detect clang/LLVM drivers and let
/// `check_pe_exe` verify the resulting PE header characteristics.
pub(crate) fn i386_laa_flags(compiler: &Path, laa: bool) -> &'static [&'static str] {
    if laa {
        return &["-Wl,--large-address-aware"];
    }
    let uses_lld = Command::new(compiler)
        .arg("--version")
        .output()
        .ok()
        .is_some_and(|out| {
            let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
            text.contains("clang") || text.contains("llvm") || err.contains("clang")
        });
    if uses_lld {
        &[]
    } else {
        &["-Wl,--disable-large-address-aware"]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeArch {
    I386,
    X86_64,
    Arm64Ec,
    Aarch64,
}

impl PeArch {
    pub(crate) fn for_single_target(selection: Selection) -> Self {
        if selection.is_macos_pe64() {
            Self::X86_64
        } else if selection.is_linux_arm64() && selection.target == "x86_64" {
            Self::Arm64Ec
        } else if selection.is_linux_arm64() && selection.target == "aarch64" {
            Self::Aarch64
        } else {
            Self::I386
        }
    }

    pub(crate) fn is_pe64(self) -> bool {
        !matches!(self, Self::I386)
    }

    pub(crate) fn subdir(self) -> &'static str {
        match self {
            Self::I386 => "i386-windows",
            Self::X86_64 | Self::Arm64Ec => "x86_64-windows",
            Self::Aarch64 => "aarch64-windows",
        }
    }

    pub(crate) fn callback_section(self) -> crate::manifest::CallbackSection {
        match self {
            Self::I386 => crate::manifest::CallbackSection::Pe32,
            Self::X86_64 | Self::Arm64Ec => crate::manifest::CallbackSection::Pe64,
            Self::Aarch64 => crate::manifest::CallbackSection::Aarch64,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::I386 => "i386 PE32",
            Self::X86_64 => "x86_64 PE64",
            Self::Arm64Ec => "ARM64EC PE64",
            Self::Aarch64 => "aarch64 PE64",
        }
    }

    pub(crate) fn cc(self) -> PathBuf {
        match self {
            Self::I386 => mingw32_gcc(),
            Self::X86_64 => mingw64_gcc(),
            Self::Arm64Ec => mingw_arm64ec_gcc(),
            Self::Aarch64 => mingw_aarch64_gcc(),
        }
    }

    fn machine_and_magic(self) -> (&'static [u8; 2], [u8; 2]) {
        match self {
            Self::I386 => (b"\x4c\x01", [0x0b, 0x01]),
            Self::X86_64 | Self::Arm64Ec => (b"\x64\x86", [0x0b, 0x02]),
            Self::Aarch64 => (b"\x64\xaa", [0x0b, 0x02]),
        }
    }

    pub(crate) fn define_flags(self, laa: bool) -> Vec<String> {
        match self {
            Self::I386 => vec![format!("-DWINELIB_LAA={}", u8::from(laa))],
            Self::X86_64 => vec!["-DWINELIB_PE64".into()],
            Self::Arm64Ec => vec!["-DWINELIB_PE64".into(), "-DWINELIB_ARM64EC".into()],
            Self::Aarch64 => vec!["-DWINELIB_PE64".into(), "-DWINELIB_AARCH64".into()],
        }
    }
}

#[derive(Default)]
pub struct Options {
    pub dlls: Vec<PathBuf>,
}

fn check_dll_filename(path: &Path, arch_label: &str) -> Result<String> {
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
    Ok(name.to_owned())
}

impl Options {
    pub fn validate_for(&self, pe_arch: PeArch) -> Result<()> {
        let arch_label = pe_arch.label();
        let mut names = BTreeSet::from([
            "winelib_bridge.dll".to_owned(),
            "winelib_bridge_ec.dll".to_owned(),
        ]);
        for path in &self.dlls {
            let name = check_dll_filename(path, arch_label)?;
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(format!("duplicate or reserved DLL name {name}").into());
            }
            if !is_dll(path, pe_arch).map_err(|e| format!("{}: {e}", path.display()))? {
                return Err(format!("expected an {arch_label} DLL: {}", path.display()).into());
            }
        }
        Ok(())
    }

    pub fn validate_for_dual_macos(&self) -> Result<Vec<(&'static str, PathBuf)>> {
        let mut seen = BTreeSet::new();
        let mut staged = Vec::with_capacity(self.dlls.len());
        for path in &self.dlls {
            let name = check_dll_filename(path, "PE")?;
            let lower = name.to_ascii_lowercase();
            if lower == "winelib_bridge.dll" || lower == "winelib_bridge_ec.dll" {
                return Err(format!("duplicate or reserved DLL name {name}").into());
            }
            let subdir = detect_dll_subdir(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .filter(|subdir| matches!(*subdir, "i386-windows" | "x86_64-windows"))
                .ok_or_else(|| format!("expected an i386 or x86_64 PE DLL: {}", path.display()))?;
            if !seen.insert((subdir, lower)) {
                return Err(format!("duplicate DLL name {name} in {subdir}").into());
            }
            staged.push((subdir, path.clone()));
        }
        Ok(staged)
    }

    pub fn validate_for_dual_arm64(&self) -> Result<Vec<(&'static str, PathBuf)>> {
        let mut seen = BTreeSet::new();
        let mut staged = Vec::with_capacity(self.dlls.len());
        for path in &self.dlls {
            let name = check_dll_filename(path, "PE")?;
            let lower = name.to_ascii_lowercase();
            if lower == "winelib_bridge.dll" || lower == "winelib_bridge_ec.dll" {
                return Err(format!("duplicate or reserved DLL name {name}").into());
            }
            let subdir = detect_dll_subdir(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .ok_or_else(|| {
                    format!(
                        "expected an i386, x86_64/ARM64EC, or aarch64 PE DLL: {}",
                        path.display()
                    )
                })?;
            if !seen.insert((subdir, lower)) {
                return Err(format!("duplicate DLL name {name} in {subdir}").into());
            }
            staged.push((subdir, path.clone()));
        }
        Ok(staged)
    }
}

// Reject wrong-bitness/arch inputs before building. This is not a trust check.
fn read_pe_header(path: &Path) -> std::io::Result<Option<[u8; 26]>> {
    let mut file = fs::File::open(path)?;
    let mut dos = [0; 64];
    if !file.metadata()?.is_file() || file.read(&mut dos)? != dos.len() || &dos[..2] != b"MZ" {
        return Ok(None);
    }
    let offset = u32::from_le_bytes(dos[60..].try_into().unwrap());
    file.seek(SeekFrom::Start(offset.into()))?;
    let mut pe = [0; 26];
    Ok((file.read(&mut pe)? == pe.len() && &pe[..4] == b"PE\0\0").then_some(pe))
}

fn is_dll(path: &Path, pe_arch: PeArch) -> std::io::Result<bool> {
    Ok(pe_characteristics_for(path, pe_arch)?.is_some_and(|flags| flags & 0x2000 != 0))
}

fn detect_dll_subdir(path: &Path) -> std::io::Result<Option<&'static str>> {
    let Some(pe) = read_pe_header(path)? else {
        return Ok(None);
    };
    let flags = u16::from_le_bytes([pe[22], pe[23]]);
    if flags & 0x2000 == 0 {
        return Ok(None);
    }
    Ok(match (&pe[4..6], &pe[24..26]) {
        (b"\x4c\x01", [0x0b, 0x01]) => Some("i386-windows"),
        (b"\x64\x86", [0x0b, 0x02]) => Some("x86_64-windows"),
        (b"\x64\xaa", [0x0b, 0x02]) => Some("aarch64-windows"),
        _ => None,
    })
}

fn pe_characteristics_for(path: &Path, pe_arch: PeArch) -> std::io::Result<Option<u16>> {
    let Some(pe) = read_pe_header(path)? else {
        return Ok(None);
    };
    let (machine, magic) = pe_arch.machine_and_magic();
    Ok((&pe[4..6] == machine && pe[24..] == magic).then(|| u16::from_le_bytes([pe[22], pe[23]])))
}

pub(crate) fn check_pe_exe(path: &Path, pe_arch: PeArch, laa: bool) -> Result<()> {
    let flags = pe_characteristics_for(path, pe_arch)?
        .ok_or_else(|| format!("invalid {} launcher", pe_arch.label()))?;
    if flags & 0x2002 != 2 {
        return Err(format!(
            "invalid {} launcher characteristics {flags:#x}",
            pe_arch.label()
        )
        .into());
    }
    if !pe_arch.is_pe64() && (flags & 0x20 != 0) != laa {
        return Err(
            format!("PE32 launcher characteristics {flags:#x} conflict with LAA={laa}").into(),
        );
    }
    Ok(())
}

pub(crate) fn check_exe(path: &Path, laa: bool) -> Result<()> {
    check_pe_exe(path, PeArch::I386, laa)
}

#[cfg(test)]
pub(crate) fn check_pe64_exe(path: &Path) -> Result<()> {
    check_pe_exe(path, PeArch::X86_64, false)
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
    pe_arch: PeArch,
}

impl Tools {
    /// Configures `cargo rustc`. No Wine installation is consulted: the
    /// paired cdylib resolves `ntdll.so` at runtime through `RTLD_NOLOAD`.
    pub fn configure(
        cmd: &mut Command,
        release: bool,
        selection: Selection,
        single: bool,
    ) -> Result<Self> {
        let pe_arch = PeArch::for_single_target(selection);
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
            cmd.args(["--", "-C", "link-arg=-Wl,-z,defs,-z,separate-code"]);
            if let Some(base) = selection.base() {
                cmd.arg("-C")
                    .arg(format!("link-arg=-Wl,--image-base={base:#x}"));
            }
        }
        Ok(Self {
            selection,
            single,
            pe_arch,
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
        let pe64 = self.pe_arch.is_pe64();
        let generated = out
            .ok_or(if pe64 {
                "PE64 paired targets require a build.rs using winelib-bindgen"
            } else {
                "WoW64 requires a build.rs using wow64_app()"
            })?
            .join("winelib");
        if !generated.join("bridge.h").is_file() {
            return Err(if pe64 {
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
                return Err(
                    format!("invalid {} import flag {flag:?}", self.pe_arch.label()).into(),
                );
            }
        }
        let app = stage.join("app");
        let pe = app.join(self.pe_arch.subdir());
        let unix = app.join(self.selection.unix_arch_dir());
        if !self.single || !options.dlls.is_empty() {
            fs::create_dir_all(&pe)?;
        }
        for dll in &options.dlls {
            fs::copy(dll, pe.join(dll.file_name().unwrap()))?;
        }
        fs::write(stage.join("bridge.c"), include_str!("wow64/bridge.c"))?;
        fs::write(stage.join("main.c"), include_str!("wow64/main.c"))?;
        let compiler = self.pe_arch.cc();
        let defines = self.pe_arch.define_flags(self.selection.laa);
        let cc = || {
            let mut cmd = Command::new(&compiler);
            cmd.current_dir(stage);
            cmd.args(&defines);
            cmd.args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror"]);
            cmd
        };
        let laa: &[&str] = if pe64 {
            &[]
        } else {
            i386_laa_flags(&compiler, self.selection.laa)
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
            return single::package(stage, name, artifact, self.selection, guest, self.pe_arch);
        }
        let exe = format!("{name}.exe");
        fs::create_dir(&unix)?;
        let so = unix.join("winelib_bridge.so");
        fs::copy(artifact, &so)?;
        image::check(&so, self.selection)?;
        crate::manifest::generate_for(&so, stage, self.pe_arch.callback_section())?;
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
        if self.pe_arch == PeArch::Arm64Ec {
            // Wine on Linux ARM64 rewrites AMD64 builtin lookups to
            // aarch64-windows. Keep a matching copy there so find_builtin_dll
            // binds aarch64-unix/winelib_bridge.so while LdrLoadDll still
            // finds the import beside x86_64-windows/<name>.exe.
            let builtin_dir = app.join("aarch64-windows");
            fs::create_dir_all(&builtin_dir)?;
            fs::copy(&bridge, builtin_dir.join("winelib_bridge.dll"))?;
        }
        check(
            cc().args(laa)
                .args(["main.c", "bridge.a", "-o"])
                .arg(pe.join(&exe)),
        )?;
        check_pe_exe(&pe.join(&exe), self.pe_arch, self.selection.laa)?;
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
    DualArm64,
    DualMacos,
}

fn inventory(app: &Path) -> Result<String> {
    contents(app, Layout::Wow64)
}

pub(crate) fn dual_inventory(app: &Path, exe_so: &str) -> Result<String> {
    contents(app, Layout::Dual(exe_so))
}

pub(crate) fn dual_arm64_inventory(app: &Path) -> Result<String> {
    contents(app, Layout::DualArm64)
}

pub(crate) fn dual_macos_inventory(app: &Path) -> Result<String> {
    contents(app, Layout::DualMacos)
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
            Layout::Wow64 | Layout::DualArm64 | Layout::DualMacos
                if dir == "launch" && kind.is_file() =>
            {
                files.insert("launch\n".into());
                continue;
            }
            Layout::Dual(exe_so) if (dir == "launch" || dir == exe_so) && kind.is_file() => {
                files.insert(format!("{}\n", dir.to_string_lossy()));
                continue;
            }
            _ => {}
        }
        let allowed_pe = match layout {
            Layout::Dual(_) => dir == "i386-windows",
            Layout::DualMacos => dir == "i386-windows" || dir == "x86_64-windows",
            _ => dir == "i386-windows" || dir == "x86_64-windows" || dir == "aarch64-windows",
        };
        let allowed_unix = match layout {
            Layout::Single(_) => false,
            Layout::Dual(_) => dir == "x86_64-unix",
            Layout::DualArm64 => dir == "aarch64-unix",
            Layout::DualMacos => dir == "x86_64-unix",
            Layout::Wow64 => dir == "x86_64-unix" || dir == "aarch64-unix",
        };
        if !kind.is_dir() || (!allowed_pe && !allowed_unix) {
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
            if matches!(layout, Layout::DualArm64)
                && dir == "aarch64-unix"
                && name == "winelib_bridge_ec.so"
            {
                let expected = "winelib_bridge.so";
                if !file_kind.is_symlink() || fs::read_link(file.path())? != Path::new(expected) {
                    return Err("unexpected ARM64 dual bridge symlink entry".into());
                }
                files.insert(format!("aarch64-unix/{name} -> {expected}\n"));
                continue;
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

pub fn publish_dual_arm64(stage: &Path, app: &Path) -> Result<()> {
    replace(stage, &stage.join("app"), app, dual_arm64_inventory)
}

pub fn publish_dual_macos(stage: &Path, app: &Path) -> Result<()> {
    replace(stage, &stage.join("app"), app, dual_macos_inventory)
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
        options.validate_for(PeArch::I386).unwrap();
        for name in ["sample.DLL", "WINELIB_BRIDGE.dll"] {
            options.dlls.push(dir.join(name));
            assert!(options
                .validate_for(PeArch::I386)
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
                .validate_for(PeArch::I386)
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
        options.validate_for(PeArch::X86_64).unwrap();
        options.validate_for(PeArch::Arm64Ec).unwrap();
        assert!(options
            .validate_for(PeArch::Aarch64)
            .unwrap_err()
            .to_string()
            .contains("expected an aarch64 PE64 DLL"));
        assert!(options
            .validate_for(PeArch::I386)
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
        .validate_for(PeArch::X86_64)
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

    #[test]
    fn validates_aarch64_pe_dual_arm64_dlls_inventory_and_priority_mingw() {
        use std::os::unix::fs::PermissionsExt;

        let dir = env::temp_dir().join(format!("winelib-arm64-pe-{}", std::process::id()));
        fs::create_dir_all(dir.join("x86")).unwrap();
        fs::create_dir_all(dir.join("x64")).unwrap();
        fs::create_dir_all(dir.join("arm64")).unwrap();

        let make_pe = |machine: [u8; 2], magic: [u8; 2], is_dll_flag: bool| {
            let mut b = [0u8; 90];
            b[0..2].copy_from_slice(b"MZ");
            b[60] = 64;
            b[64..68].copy_from_slice(b"PE\0\0");
            b[68..70].copy_from_slice(&machine);
            b[86] = 0x22;
            b[87] = if is_dll_flag { 0x20 } else { 0x00 };
            b[88..90].copy_from_slice(&magic);
            b
        };

        let dll_x86 = dir.join("x86/foo.dll");
        let dll_x64 = dir.join("x64/foo.dll");
        let dll_a64 = dir.join("arm64/foo.dll");
        fs::write(&dll_x86, make_pe(*b"\x4c\x01", [0x0b, 0x01], true)).unwrap();
        fs::write(&dll_x64, make_pe(*b"\x64\x86", [0x0b, 0x02], true)).unwrap();
        fs::write(&dll_a64, make_pe(*b"\x64\xaa", [0x0b, 0x02], true)).unwrap();

        let exe_a64 = dir.join("app_a64.exe");
        fs::write(&exe_a64, make_pe(*b"\x64\xaa", [0x0b, 0x02], false)).unwrap();
        check_pe_exe(&exe_a64, PeArch::Aarch64, false).unwrap();
        assert!(check_pe_exe(&exe_a64, PeArch::Arm64Ec, false).is_err());

        Options {
            dlls: vec![dll_a64.clone()],
        }
        .validate_for(PeArch::Aarch64)
        .unwrap();

        // Same filename across distinct architectures is allowed in 3-way ARM64 dual.
        let staged = Options {
            dlls: vec![dll_x86.clone(), dll_x64.clone(), dll_a64.clone()],
        }
        .validate_for_dual_arm64()
        .unwrap();
        assert_eq!(
            staged.iter().map(|(sub, _)| *sub).collect::<Vec<_>>(),
            vec!["i386-windows", "x86_64-windows", "aarch64-windows"]
        );

        // Duplicate within the same architecture is rejected.
        assert!(Options {
            dlls: vec![dll_a64.clone(), dll_a64.clone()],
        }
        .validate_for_dual_arm64()
        .is_err());

        // Reserved ARM64EC bridge DLL name is rejected.
        let reserved_ec = dir.join("x64/winelib_bridge_ec.dll");
        fs::write(&reserved_ec, make_pe(*b"\x64\x86", [0x0b, 0x02], true)).unwrap();
        assert!(Options {
            dlls: vec![reserved_ec.clone()],
        }
        .validate_for(PeArch::Arm64Ec)
        .is_err());
        assert!(Options {
            dlls: vec![reserved_ec],
        }
        .validate_for_dual_arm64()
        .is_err());

        // DualArm64 inventory allows all 3 PE subdirs + aarch64-unix bridge & symlink + launch.
        let app = dir.join("dual_app");
        for sub in [
            "aarch64-unix",
            "x86_64-windows",
            "i386-windows",
            "aarch64-windows",
        ] {
            fs::create_dir_all(app.join(sub)).unwrap();
        }
        fs::write(app.join("launch"), "x").unwrap();
        fs::write(app.join("aarch64-unix/winelib_bridge.so"), "x").unwrap();
        std::os::unix::fs::symlink(
            "winelib_bridge.so",
            app.join("aarch64-unix/winelib_bridge_ec.so"),
        )
        .unwrap();
        fs::write(app.join("x86_64-windows/demo.exe"), "x").unwrap();
        fs::write(app.join("i386-windows/demo.exe"), "x").unwrap();
        fs::write(app.join("aarch64-windows/demo.exe"), "x").unwrap();
        let inv = dual_arm64_inventory(&app).unwrap();
        assert!(inv.contains("aarch64-unix/winelib_bridge.so\n"));
        assert!(inv.contains("aarch64-unix/winelib_bridge_ec.so -> winelib_bridge.so\n"));
        assert!(inv.contains("aarch64-windows/demo.exe\n"));
        assert!(inv.contains("launch\n"));
        fs::remove_file(app.join("aarch64-unix/winelib_bridge_ec.so")).unwrap();
        fs::write(app.join("aarch64-unix/winelib_bridge_ec.so"), "regular").unwrap();
        assert!(dual_arm64_inventory(&app).is_err());

        // Priority bins (LLVM_MINGW_PREFIX/bin) override PATH.
        let prio = dir.join("llvm-mingw/bin");
        let on_path = dir.join("usr/bin");
        fs::create_dir_all(&prio).unwrap();
        fs::create_dir_all(&on_path).unwrap();
        let tool = "arm64ec-w64-mingw32-gcc";
        for p in [prio.join(tool), on_path.join(tool)] {
            fs::write(&p, "").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path_val = env::join_paths([on_path.as_path()]).unwrap();
        assert_eq!(
            find_mingw_gcc_priority_in(&[tool], std::slice::from_ref(&prio), Some(&path_val), &[]),
            prio.join(tool)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validates_macos_dual_dlls_inventory_and_publish() {
        let dir = env::temp_dir().join(format!("winelib-macos-dual-pe-{}", std::process::id()));
        fs::create_dir_all(dir.join("x86")).unwrap();
        fs::create_dir_all(dir.join("x64")).unwrap();
        fs::create_dir_all(dir.join("arm64")).unwrap();

        let make_pe = |machine: [u8; 2], magic: [u8; 2], is_dll_flag: bool| {
            let mut b = [0u8; 90];
            b[0..2].copy_from_slice(b"MZ");
            b[60] = 64;
            b[64..68].copy_from_slice(b"PE\0\0");
            b[68..70].copy_from_slice(&machine);
            b[86] = 0x22;
            b[87] = if is_dll_flag { 0x20 } else { 0x00 };
            b[88..90].copy_from_slice(&magic);
            b
        };

        let dll_x86 = dir.join("x86/foo.dll");
        let dll_x64 = dir.join("x64/foo.dll");
        let dll_a64 = dir.join("arm64/foo.dll");
        fs::write(&dll_x86, make_pe(*b"\x4c\x01", [0x0b, 0x01], true)).unwrap();
        fs::write(&dll_x64, make_pe(*b"\x64\x86", [0x0b, 0x02], true)).unwrap();
        fs::write(&dll_a64, make_pe(*b"\x64\xaa", [0x0b, 0x02], true)).unwrap();

        // 2-way macOS dual accepts i386 and x86_64 DLLs, including equal names
        // across architectures, and rejects AArch64 or duplicate names.
        let staged = Options {
            dlls: vec![dll_x86.clone(), dll_x64.clone()],
        }
        .validate_for_dual_macos()
        .unwrap();
        assert_eq!(
            staged.iter().map(|(sub, _)| *sub).collect::<Vec<_>>(),
            vec!["i386-windows", "x86_64-windows"]
        );
        assert!(Options {
            dlls: vec![dll_a64.clone()],
        }
        .validate_for_dual_macos()
        .unwrap_err()
        .to_string()
        .contains("expected an i386 or x86_64 PE DLL"));
        assert!(Options {
            dlls: vec![dll_x86.clone(), dll_x86.clone()],
        }
        .validate_for_dual_macos()
        .is_err());
        let reserved = dir.join("x64/winelib_bridge.dll");
        fs::write(&reserved, make_pe(*b"\x64\x86", [0x0b, 0x02], true)).unwrap();
        assert!(Options {
            dlls: vec![reserved],
        }
        .validate_for_dual_macos()
        .is_err());

        let app = dir.join("app");
        for sub in ["x86_64-unix", "x86_64-windows", "i386-windows"] {
            fs::create_dir_all(app.join(sub)).unwrap();
        }
        fs::write(app.join("launch"), "x").unwrap();
        fs::write(app.join("x86_64-unix/winelib_bridge.so"), "x").unwrap();
        fs::write(app.join("x86_64-windows/demo.exe"), "x").unwrap();
        fs::write(app.join("x86_64-windows/winelib_bridge.dll"), "x").unwrap();
        fs::write(app.join("i386-windows/demo.exe"), "x").unwrap();
        fs::write(app.join("i386-windows/winelib_bridge.dll"), "x").unwrap();
        let inv = dual_macos_inventory(&app).unwrap();
        assert_eq!(
            inv,
            "i386-windows/demo.exe\n\
             i386-windows/winelib_bridge.dll\n\
             launch\n\
             x86_64-unix/winelib_bridge.so\n\
             x86_64-windows/demo.exe\n\
             x86_64-windows/winelib_bridge.dll\n"
        );
        // The Unix bridge must be a regular file, not the Linux bundle symlink.
        fs::remove_file(app.join("x86_64-unix/winelib_bridge.so")).unwrap();
        std::os::unix::fs::symlink("../demo.exe.so", app.join("x86_64-unix/winelib_bridge.so"))
            .unwrap();
        assert!(dual_macos_inventory(&app).is_err());
        fs::remove_file(app.join("x86_64-unix/winelib_bridge.so")).unwrap();
        fs::write(app.join("x86_64-unix/winelib_bridge.so"), "x").unwrap();
        // No third architecture and no Linux .exe.so payload.
        fs::create_dir_all(app.join("aarch64-windows")).unwrap();
        assert!(dual_macos_inventory(&app).is_err());
        fs::remove_dir(app.join("aarch64-windows")).unwrap();
        fs::write(app.join("demo.exe.so"), "x").unwrap();
        assert!(dual_macos_inventory(&app).is_err());
        fs::remove_file(app.join("demo.exe.so")).unwrap();

        let app = dir.join("published");
        let stage = dir.join("stage");
        fs::create_dir_all(&stage).unwrap();
        let publish = |tag: &str| -> Result<()> {
            let staged_app = stage.join("app");
            fs::create_dir_all(staged_app.join("x86_64-unix"))?;
            fs::create_dir_all(staged_app.join("x86_64-windows"))?;
            fs::create_dir_all(staged_app.join("i386-windows"))?;
            fs::write(staged_app.join("launch"), tag)?;
            fs::write(staged_app.join("x86_64-unix/winelib_bridge.so"), tag)?;
            fs::write(staged_app.join("x86_64-windows/demo.exe"), tag)?;
            fs::write(staged_app.join("x86_64-windows/winelib_bridge.dll"), tag)?;
            fs::write(staged_app.join("i386-windows/demo.exe"), tag)?;
            fs::write(staged_app.join("i386-windows/winelib_bridge.dll"), tag)?;
            fs::write(
                staged_app.join(".winelib-files"),
                dual_macos_inventory(&staged_app)?,
            )?;
            publish_dual_macos(&stage, &app)
        };
        publish("v1").unwrap();
        assert_eq!(fs::read_to_string(app.join("launch")).unwrap(), "v1");
        publish("v2").unwrap();
        assert_eq!(fs::read_to_string(app.join("launch")).unwrap(), "v2");
        let _ = fs::remove_dir_all(stage.join("previous"));
        // Extra files in the published bundle must block replacement.
        fs::write(app.join("i386-windows/custom.dll"), "keep").unwrap();
        assert!(publish("v3").is_err());
        assert_eq!(fs::read_to_string(app.join("launch")).unwrap(), "v2");
        assert_eq!(
            fs::read_to_string(app.join("i386-windows/custom.dll")).unwrap(),
            "keep"
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
