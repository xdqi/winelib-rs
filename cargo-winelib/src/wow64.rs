//! Package an ELF64 application with a paired or embedded PE32 bootstrap.
mod single;
use super::{check, image, selection::Selection, wine::Wine, Result};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Default)]
pub struct Options {
    pub dlls: Vec<PathBuf>,
}

impl Options {
    pub fn validate(&self) -> Result<()> {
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
                return Err(format!("invalid PE32 DLL name {name:?}").into());
            }
            if !names.insert(name.to_ascii_lowercase()) {
                return Err(format!("duplicate or reserved DLL name {name}").into());
            }
            if !is_i386_dll(path).map_err(|e| format!("{}: {e}", path.display()))? {
                return Err(format!("expected an i386 PE32 DLL: {}", path.display()).into());
            }
        }
        Ok(())
    }
}

// Reject wrong-bitness inputs before building. This is not a trust check.
fn is_i386_dll(path: &Path) -> std::io::Result<bool> {
    Ok(pe_characteristics(path)?.is_some_and(|flags| flags & 0x2000 != 0))
}

fn pe_characteristics(path: &Path) -> std::io::Result<Option<u16>> {
    let mut file = fs::File::open(path)?;
    let mut dos = [0; 64];
    if !file.metadata()?.is_file() || file.read(&mut dos)? != dos.len() || &dos[..2] != b"MZ" {
        return Ok(None);
    }
    let offset = u32::from_le_bytes(dos[60..].try_into().unwrap());
    file.seek(SeekFrom::Start(offset.into()))?;
    let mut pe = [0; 26];
    Ok((file.read(&mut pe)? == pe.len()
        && &pe[..6] == b"PE\0\0\x4c\x01"
        && pe[24..] == [0x0b, 0x01])
    .then(|| u16::from_le_bytes([pe[22], pe[23]])))
}

fn check_exe(path: &Path, laa: bool) -> Result<()> {
    let flags = pe_characteristics(path)?.ok_or("invalid PE32 launcher")?;
    if flags & 0x2002 != 2 || (flags & 0x20 != 0) != laa {
        return Err(
            format!("PE32 launcher characteristics {flags:#x} conflict with LAA={laa}").into(),
        );
    }
    Ok(())
}

pub struct Tools {
    crt: Option<PathBuf>,
    selection: Selection,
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
        let crt = if lib == wine.root.join("lib64/wine") && !lib.join("i386-windows").is_dir() {
            wine.root.join("lib/wine/i386-windows/libwinecrt0.a")
        } else {
            lib.join("i386-windows/libwinecrt0.a")
        };
        let unix = lib.join("x86_64-unix");
        for file in [unix.join("ntdll.so")]
            .iter()
            .chain((!single).then_some(&crt))
        {
            if !file.is_file() || !file.canonicalize()?.starts_with(&wine.root) {
                return Err(format!(
                    "missing or foreign WoW64 library {} (check WINE_LIBDIR and WINELIB_WINE_ROOT)",
                    file.display()
                )
                .into());
            }
        }
        let profile = if release { "release" } else { "dev" };
        cmd.args([
            "--crate-type",
            if single { "staticlib" } else { "cdylib" },
            "--config",
        ])
        .arg(format!("profile.{profile}.panic=\"abort\""));
        if single {
            return Ok(Self {
                selection,
                crt: None,
            });
        }
        cmd.args(["--", "-C", "link-arg=-Wl,-z,defs", "-L"])
            .arg(format!("native={}", unix.canonicalize()?.display()))
            .args(["-l", "dylib:+verbatim=ntdll.so"]);
        if let Some(base) = selection.base() {
            cmd.arg("-C")
                .arg(format!("link-arg=-Wl,--image-base={base:#x}"));
        }
        Ok(Self {
            selection,
            crt: Some(crt.canonicalize()?),
        })
    }

    pub fn package(
        &self,
        stage: &Path,
        name: &str,
        artifact: &Path,
        out: Option<&Path>,
        options: &Options,
        wine: &Wine,
    ) -> Result<()> {
        let generated = out
            .ok_or("WoW64 requires a build.rs using wow64_app()")?
            .join("winelib");
        if !generated.join("bridge.h").is_file() {
            return Err(
                "missing generated WoW64 bridge; call wow64_app().write() in build.rs".into(),
            );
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
        let unix = app.join("x86_64-unix");
        if self.crt.is_some() || !options.dlls.is_empty() {
            fs::create_dir_all(&pe)?;
        }
        for dll in &options.dlls {
            fs::copy(dll, pe.join(dll.file_name().unwrap()))?;
        }
        fs::write(stage.join("bridge.c"), include_str!("wow64/bridge.c"))?;
        fs::write(stage.join("main.c"), include_str!("wow64/main.c"))?;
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
        let Some(crt) = &self.crt else {
            let mut guest = cc();
            guest
                .arg("-DWINELIB_SINGLE")
                .arg("-I")
                .arg(generated)
                .args([laa, "main.c", "bridge.c", "boot.c", "-lntdll"])
                .args(libs.lines())
                .args(["-o", "guest.exe"]);
            return single::package(stage, name, artifact, self.selection, wine, guest);
        };
        let exe = format!("{name}.exe");
        fs::create_dir(&unix)?;
        let so = unix.join("winelib_bridge.so");
        fs::copy(artifact, &so)?;
        image::check(&so, self.selection)?;
        crate::manifest::generate(&so, stage)?;
        let bridge = pe.join("winelib_bridge.dll");
        check(
            cc().arg("-I")
                .arg(generated)
                .args(["-shared", "bridge.c"])
                .arg(crt)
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
        check_exe(&pe.join(&exe), self.selection.laa)?;
        if self.selection.base().is_some() {
            image::launcher(stage, &app, &exe, self.selection, wine)?;
        }
        fs::write(app.join(".winelib-files"), inventory(&app)?)?;
        Ok(())
    }
}

// A successful rebuild must not carry over a DLL omitted from --dll, or
// silently remove files someone added by hand to a previous bundle.
fn inventory(app: &Path) -> Result<String> {
    contents(app, None)
}

fn contents(app: &Path, single: Option<&str>) -> Result<String> {
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(app)? {
        let entry = entry?;
        let dir = entry.file_name();
        if single.is_none() && dir == ".winelib-files" && entry.file_type()?.is_file() {
            continue;
        }
        if dir == single.unwrap_or("launch") && entry.file_type()?.is_file() {
            files.insert(format!("{}\n", dir.to_string_lossy()));
            continue;
        }
        if !entry.file_type()?.is_dir()
            || (dir != "i386-windows" && (single.is_some() || dir != "x86_64-unix"))
        {
            return Err(format!("unexpected bundle entry {dir:?}").into());
        }
        if single.is_some() {
            files.insert(format!("{}/\n", dir.to_string_lossy()));
        }
        for file in fs::read_dir(entry.path())? {
            let file = file?;
            let name = file
                .file_name()
                .into_string()
                .map_err(|_| "invalid bundle filename")?;
            if !file.file_type()?.is_file() || name.contains('\n') {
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

// Publish the inventory atomically with the directory, outside the payload.
// Without additional DLLs the application directory holds exactly one file.
pub fn publish_single(stage: &Path, dest: &Path, name: &str) -> Result<()> {
    let exe = format!("{name}.dll");
    let next = stage.join("single");
    fs::create_dir(&next)?;
    fs::rename(stage.join("app"), next.join("app"))?;
    fs::write(
        next.join(".winelib-files"),
        contents(&next.join("app"), Some(&exe))?,
    )?;
    replace(stage, &next, dest, |dir| {
        if fs::read_dir(dir)?.count() != 2 || dir.join("app").is_symlink() {
            return Err("refusing to replace modified single-ELF directory".into());
        }
        contents(&dir.join("app"), Some(&exe))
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
        options.validate().unwrap();
        for name in ["sample.DLL", "WINELIB_BRIDGE.dll"] {
            options.dlls.push(dir.join(name));
            assert!(options
                .validate()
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
                .validate()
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
}
