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
    pub fn discover(run: bool) -> Result<Self> {
        Self::select(
            env::var_os(ROOT).as_deref(),
            &env::var_os("PATH").unwrap_or_default(),
            env::var_os("WINEBUILD").as_deref(),
            run,
        )
    }

    fn select(
        prefix: Option<&OsStr>,
        path: &OsStr,
        builder: Option<&OsStr>,
        run: bool,
    ) -> Result<Self> {
        let gcc = match prefix {
            Some(p) if p.is_empty() => return Err(format!("{ROOT} is empty").into()),
            Some(p) => Path::new(p).join("bin/winegcc"),
            None => env::split_paths(path)
                .map(|dir| dir.join("winegcc"))
                .find(|p| executable(p))
                .ok_or_else(|| {
                    format!("winegcc not found on PATH; set {ROOT} to a Wine installation prefix")
                })?,
        };
        // Follow alternatives such as /usr/bin/winegcc -> /opt/wine-staging/bin/winegcc.
        // Keep the public bin directory for distro wrappers under libexec.
        let real = gcc
            .canonicalize()
            .map_err(|e| format!("{}: {e} (check {ROOT})", gcc.display()))?;
        let bin = if real.ends_with("bin/winegcc") {
            real.parent().unwrap().to_owned()
        } else {
            gcc.parent().unwrap().canonicalize()?
        };
        if !bin.ends_with("bin") {
            return Err(format!("expected <prefix>/bin/winegcc; set {ROOT}").into());
        }
        let root = bin.parent().unwrap().to_owned();
        require_tool(&root, &bin.join("winegcc"))?;
        let winebuild = bin.join(builder.unwrap_or_else(|| OsStr::new("winebuild")));
        require_tool(&root, &winebuild)?;
        if run {
            for name in ["wine", "wineboot", "wineserver"] {
                require_tool(&root, &bin.join(name))?;
            }
        }
        Ok(Self { root, winebuild })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn one_installation_for_tools_runtime() {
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
        let selected = Wine::select(None, &path, None, false).unwrap();
        assert_eq!(selected.root, first);
        assert_eq!(selected.winebuild, first.join("bin/winebuild"));
        let explicit = Some(second.as_os_str());
        assert_eq!(
            Wine::select(explicit, &path, None, false).unwrap().root,
            second
        );
        assert!(
            Wine::select(explicit, &path, Some(selected.winebuild.as_os_str()), false).is_err()
        );
        assert!(Wine::select(None, &path, None, true).is_err());
        for name in ["wine", "wineboot", "wineserver"] {
            symlink("winegcc", first.join("bin").join(name)).unwrap();
        }
        assert_eq!(Wine::select(None, &path, None, true).unwrap().root, first);
        fs::remove_file(&selected.winebuild).unwrap();
        assert!(Wine::select(None, &path, None, false).is_err());

        fs::remove_dir_all(dir).unwrap();
    }
}
