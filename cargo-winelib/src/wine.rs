//! Select one installed Wine toolchain for linking and isolated execution.
use super::Result;
use std::{
    env,
    ffi::OsStr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

pub const ROOT: &str = "WINELIB_WINE_ROOT";

pub struct Wine {
    pub root: PathBuf,
    pub winebuild: PathBuf,
}

fn executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn require_tool(root: &Path, path: &Path) -> Result<()> {
    if !executable(path) {
        return Err(format!("missing executable {} (check {ROOT})", path.display()).into());
    }
    if !path.canonicalize()?.starts_with(root) {
        return Err(format!(
            "{} resolves outside Wine installation {}",
            path.display(),
            root.display()
        )
        .into());
    }
    Ok(())
}

impl Wine {
    pub fn discover(run: bool, wow64: bool) -> Result<Self> {
        Self::select(
            env::var_os(ROOT).as_deref(),
            &env::var_os("PATH").unwrap_or_default(),
            env::var_os("WINEBUILD").as_deref(),
            run,
            if wow64 { "winebuild" } else { "winegcc" },
        )
    }

    // WineHQ 10 keeps the PE32 CRT in lib/wine but the ELF64 runtime in
    // lib64/wine. A user override still selects one specific Unix library.
    pub fn unix_libdir(&self) -> PathBuf {
        env::var_os("WINE_LIBDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.default_unix_libdir())
    }

    fn default_unix_libdir(&self) -> PathBuf {
        let lib = self.root.join("lib/wine");
        let lib64 = self.root.join("lib64/wine");
        if !lib.join("x86_64-unix/ntdll.so").is_file()
            && lib64.join("x86_64-unix/ntdll.so").is_file()
        {
            lib64
        } else {
            lib
        }
    }

    fn select(
        prefix: Option<&OsStr>,
        path: &OsStr,
        builder: Option<&OsStr>,
        run: bool,
        tool: &str,
    ) -> Result<Self> {
        let candidate = match prefix {
            Some(p) if p.is_empty() => return Err(format!("{ROOT} is empty").into()),
            Some(p) => Path::new(p).join("bin").join(tool),
            None => env::split_paths(path)
                .map(|dir| dir.join(tool))
                .find(|p| executable(p))
                .ok_or_else(|| {
                    format!("{tool} not found on PATH; set {ROOT} to a Wine installation prefix")
                })?,
        };
        // Follow alternatives such as /usr/bin/winegcc -> /opt/wine-staging/bin/winegcc.
        // Keep the public bin directory for distro wrappers under libexec.
        let real = candidate
            .canonicalize()
            .map_err(|e| format!("{}: {e} (check {ROOT})", candidate.display()))?;
        let bin = if real.ends_with(Path::new("bin").join(tool)) {
            real.parent().unwrap().to_owned()
        } else {
            candidate.parent().unwrap().canonicalize()?
        };
        if !bin.ends_with("bin") {
            return Err(format!("expected <prefix>/bin/{tool}; set {ROOT}").into());
        }
        let root = bin.parent().unwrap().to_owned();
        require_tool(&root, &bin.join(tool))?;
        let winebuild = bin.join(builder.unwrap_or_else(|| OsStr::new("winebuild")));
        require_tool(&root, &winebuild)?;
        if run {
            // Paired applications can run with just wine64 + PE32 modules.
            let loader = if tool == "winebuild" && executable(&bin.join("wine64")) {
                "wine64"
            } else {
                "wine"
            };
            for name in [loader, "wineboot", "wineserver"] {
                require_tool(&root, &bin.join(name))?;
            }
        }
        Ok(Self { root, winebuild })
    }
}

// winegcc can fall back to a system libdir when its own multilib archives are absent.
pub fn check_crt(root: &Path, crt: &Path) -> Result<()> {
    let real = crt.canonicalize()?;
    if !["lib", "lib32", "lib64"]
        .iter()
        .any(|dir| real.starts_with(root.join(dir)))
    {
        return Err(format!(
            "winegcc selected {} outside {} (check the target's Wine Unix development libraries)",
            real.display(),
            root.display()
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn paired_split_installation_needs_no_elf32_loader() {
        let dir = env::temp_dir().join(format!("winelib-wine-split-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let root = dir.canonicalize().unwrap();
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        for name in ["winebuild", "wine64", "wineboot", "wineserver"] {
            fs::write(bin.join(name), "").unwrap();
            fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let wine = Wine::select(
            Some(root.as_os_str()),
            OsStr::new(""),
            None,
            true,
            "winebuild",
        )
        .unwrap();
        let lib = root.join("lib/wine");
        let lib64 = root.join("lib64/wine");
        fs::create_dir_all(lib.join("i386-windows")).unwrap();
        for path in [&lib64, &lib] {
            fs::create_dir_all(path.join("x86_64-unix")).unwrap();
            fs::write(path.join("x86_64-unix/ntdll.so"), "").unwrap();
            assert_eq!(wine.default_unix_libdir(), *path);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn one_installation_for_tools_runtime_and_crt() {
        let dir = env::temp_dir().join(format!("winelib-wine-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let first = dir.join("first");
        let second = dir.join("second");
        let aliases = dir.join("aliases");
        fs::create_dir(&aliases).unwrap();
        for root in [&first, &second] {
            fs::create_dir_all(root.join("bin")).unwrap();
            for name in ["winegcc", "winebuild"] {
                let tool = root.join("bin").join(name);
                fs::write(&tool, "").unwrap();
                fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        symlink(first.join("bin/winegcc"), aliases.join("winegcc")).unwrap();
        let path = env::join_paths([aliases, second.join("bin")]).unwrap();
        let selected = Wine::select(None, &path, None, false, "winegcc").unwrap();
        assert_eq!(selected.root, first);
        assert_eq!(selected.winebuild, first.join("bin/winebuild"));
        let explicit = Some(second.as_os_str());
        assert_eq!(
            Wine::select(explicit, &path, None, false, "winegcc")
                .unwrap()
                .root,
            second
        );
        assert!(Wine::select(
            explicit,
            &path,
            Some(selected.winebuild.as_os_str()),
            false,
            "winegcc"
        )
        .is_err());
        assert!(Wine::select(None, &path, None, true, "winegcc").is_err());
        for name in ["wine", "wineboot", "wineserver"] {
            symlink("winegcc", first.join("bin").join(name)).unwrap();
        }
        assert_eq!(
            Wine::select(None, &path, None, true, "winegcc")
                .unwrap()
                .root,
            first
        );
        fs::remove_file(second.join("bin/winegcc")).unwrap();
        assert_eq!(
            Wine::select(explicit, &path, None, false, "winebuild")
                .unwrap()
                .root,
            second
        );
        assert!(Wine::select(explicit, &path, None, false, "winegcc").is_err());
        fs::remove_file(&selected.winebuild).unwrap();
        assert!(Wine::select(None, &path, None, false, "winegcc").is_err());

        let lib = first.join("lib/wine/i386-unix");
        fs::create_dir_all(&lib).unwrap();
        let crt = lib.join("libwinecrt0.a");
        fs::write(&crt, "").unwrap();
        check_crt(&first, &crt).unwrap();
        assert!(check_crt(&second, &crt).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
