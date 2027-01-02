//! Shared Cargo manifest configuration for build scripts and cargo-winelib.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use toml_edit::{Document, Item, TableLike};

/// Merged manifest settings, before CLI overrides and platform defaults.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Internal ABI name, as returned by [`abi_name`].
    pub abi: Option<String>,
    /// Memory policy requested by the application.
    pub memory: Option<String>,
    /// Whether to pack the launcher and built-in modules into a single file.
    pub single_file: Option<bool>,
    /// Explicit PE32 large-address-aware flag, if provided.
    pub large_address_aware: Option<bool>,
    /// Staged DLL paths resolved relative to the declaring manifest.
    pub dll: Option<Vec<PathBuf>>,
    /// Existing manifests read during discovery, for `cargo:rerun-if-changed`.
    pub manifests: Vec<PathBuf>,
}

/// Translate a public CLI or manifest ABI spelling to its internal name.
pub fn abi_name(abi: &str) -> Result<&'static str, Box<dyn Error>> {
    match abi {
        "win64" => Ok("x86_64"),
        "win32" => Ok("i386"),
        "arm64" => Ok("aarch64"),
        "wow64" => Ok("wow64"),
        "dual" => Ok("dual"),
        _ => {
            Err(format!("invalid ABI {abi:?}; expected win64, win32, arm64, wow64 or dual").into())
        }
    }
}

fn read(path: &Path) -> Result<Document<String>, Box<dyn Error>> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Document::parse(text).map_err(|e| format!("{}: {e}", path.display()).into())
}

fn table<'a>(item: &'a Item, key: &str) -> Result<&'a dyn TableLike, Box<dyn Error>> {
    item.as_table_like()
        .ok_or_else(|| format!("{key}: expected a table").into())
}

fn apply(
    config: &mut Config,
    fields: &dyn TableLike,
    dir: &Path,
    section: &str,
    triple: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    for (name, item) in fields.iter() {
        let key = format!("{section}.{name}");
        match name {
            "abi" => {
                let abi = item
                    .as_str()
                    .ok_or_else(|| format!("{key}: expected a string"))?;
                config.abi = Some(abi_name(abi).map_err(|e| format!("{key}: {e}"))?.into());
            }
            "memory" => match item.as_str() {
                Some(value @ ("native" | "mixed" | "low31" | "low32")) => {
                    config.memory = Some(value.into())
                }
                _ => return Err(format!("{key}: expected native, mixed, low31 or low32").into()),
            },
            "single-file" | "large-address-aware" => {
                let value = item
                    .as_bool()
                    .ok_or_else(|| format!("{key}: expected a boolean"))?;
                if name == "single-file" {
                    config.single_file = Some(value);
                } else {
                    config.large_address_aware = Some(value);
                }
            }
            "dll" => {
                let paths = item
                    .as_array()
                    .ok_or_else(|| format!("{key}: expected an array of strings"))?;
                let mut resolved = Vec::new();
                for (index, path) in paths.iter().enumerate() {
                    let path = path
                        .as_str()
                        .ok_or_else(|| format!("{key}[{index}]: expected a string"))?;
                    resolved.push(dir.join(path));
                }
                config.dll = Some(resolved);
            }
            "target" if triple.is_some() => (),
            _ => return Err(format!("unknown field {key}").into()),
        }
    }
    // Apply targets last regardless of TOML order. Validate inactive targets too.
    if let (Some(triple), Some(targets)) = (triple, fields.get("target")) {
        for (target, item) in table(targets, &format!("{section}.target"))?.iter() {
            let key = format!("{section}.target.{target}");
            let mut unused = Config::default();
            let dest = if target == triple {
                &mut *config
            } else {
                &mut unused
            };
            apply(dest, table(item, &key)?, dir, &key, None)?;
        }
    }
    Ok(())
}

impl Config {
    fn overlay(
        &mut self,
        path: &Path,
        doc: &Document<String>,
        scope: &str,
        triple: &str,
    ) -> Result<(), Box<dyn Error>> {
        let mut fields: &dyn TableLike = doc.as_table();
        for key in [scope, "metadata", "winelib"] {
            let Some(item) = fields.get(key) else {
                return Ok(());
            };
            fields = table(item, key).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        apply(
            self,
            fields,
            path.parent().unwrap(),
            &format!("{scope}.metadata.winelib"),
            Some(triple),
        )
        .map_err(|e| format!("{}: {e}", path.display()).into())
    }
}

/// Load workspace defaults followed by package overrides. Within each scope,
/// the exact Rust target triple wins. Arrays replace rather than concatenate.
pub fn load(manifest: &Path, triple: &str) -> Result<Config, Box<dyn Error>> {
    let doc = read(manifest)?;
    let mut config = Config {
        manifests: vec![manifest.to_owned()],
        ..Config::default()
    };
    let dir = manifest.parent().unwrap();
    let explicit = doc.get("package").and_then(|p| p.get("workspace"));
    if doc.contains_key("workspace") {
        if explicit.is_some() {
            return Err(format!(
                "{}: cannot specify both workspace and package.workspace",
                manifest.display()
            )
            .into());
        }
        config.overlay(manifest, &doc, "workspace", triple)?;
    } else if let Some(root) = explicit {
        let root = root
            .as_str()
            .ok_or_else(|| format!("{}: package.workspace must be a string", manifest.display()))?;
        let path = dir.join(root).join("Cargo.toml");
        let workspace = read(&path)?;
        if !workspace.contains_key("workspace") {
            return Err(format!("{}: missing [workspace]", path.display()).into());
        }
        config.overlay(&path, &workspace, "workspace", triple)?;
        config.manifests.push(path);
    } else {
        for ancestor in std::env::current_dir()?.join(dir).ancestors().skip(1) {
            let path = ancestor.join("Cargo.toml");
            if !path.try_exists()? {
                continue;
            }
            let candidate = read(&path)?;
            config.manifests.push(path.clone());
            if let Some(workspace) = candidate.get("workspace") {
                let member = std::env::current_dir()?.join(dir);
                if workspace
                    .get("exclude")
                    .and_then(Item::as_array)
                    .is_some_and(|paths| {
                        paths
                            .iter()
                            .filter_map(|v| v.as_str())
                            .any(|path| member.starts_with(ancestor.join(path)))
                    })
                {
                    break;
                }
                config.overlay(&path, &candidate, "workspace", triple)?;
                break;
            }
        }
    }
    config.overlay(manifest, &doc, "package", triple)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static ID: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let id = ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("winelib-project-{}-{id}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn write(&self, dir: &str, text: &str) -> PathBuf {
            let dir = self.0.join(dir);
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join("Cargo.toml");
            fs::write(&path, text).unwrap();
            path
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn excluded_packages_do_not_inherit_workspace_policy() {
        let f = Fixture::new();
        f.write(
            "",
            "[workspace]\nexclude=['standalone']\n[workspace.metadata.winelib]\nabi='dual'",
        );
        let p = f.write("standalone", "[package]\nname='outside'");
        assert!(load(&p, "x86_64-unknown-linux-gnu").unwrap().abi.is_none());
    }

    #[test]
    fn public_names_only() {
        for (name, internal) in [
            ("win64", "x86_64"),
            ("win32", "i386"),
            ("arm64", "aarch64"),
            ("wow64", "wow64"),
            ("dual", "dual"),
        ] {
            assert_eq!(abi_name(name).unwrap(), internal);
        }
        assert!(abi_name("x86_64").is_err());
    }

    #[test]
    fn scope_then_target_precedence() {
        let f = Fixture::new();
        let root = f.write(
            "",
            r#"
            [workspace.metadata.winelib]
            abi = "win32"
            memory = "native"
            dll = ["a", "b"]
            large-address-aware = true
            [workspace.metadata.winelib.target.x86_64-unknown-linux-gnu]
            abi = "dual"
            memory = "mixed"
            dll = ["../lib/c.dll"]
        "#,
        );
        let member = f.write(
            "app",
            r#"
            [package.metadata.winelib]
            abi = "win64"
            single-file = true
            [package.metadata.winelib.target.x86_64-unknown-linux-gnu]
            single-file = false
            [package.metadata.winelib.target.other]
            dll = []
        "#,
        );
        let c = load(&member, "x86_64-unknown-linux-gnu").unwrap();
        assert_eq!(c.abi.as_deref(), Some("x86_64"));
        assert_eq!(c.memory.as_deref(), Some("mixed"));
        assert_eq!(c.single_file, Some(false));
        assert_eq!(c.large_address_aware, Some(true));
        assert_eq!(c.dll, Some(vec![f.0.join("../lib/c.dll")]));
        assert_eq!(load(&member, "other").unwrap().dll, Some(vec![]));
        assert_eq!(c.manifests, [member, root]);
    }

    #[test]
    fn explicit_workspace_and_local_paths() {
        let f = Fixture::new();
        f.write("", "[workspace.metadata.winelib]\nabi='win32'");
        f.write("ws", "[workspace.metadata.winelib]\nabi='arm64'");
        let path = f.write(
            "app",
            "[package]\nworkspace='../ws'\nmetadata.winelib.dll=['bin/a.dll']",
        );
        let c = load(&path, "host").unwrap();
        assert_eq!(c.abi.as_deref(), Some("aarch64"));
        assert_eq!(c.dll, Some(vec![f.0.join("app/bin/a.dll")]));
        assert_eq!(c.manifests, [path, f.0.join("app/../ws/Cargo.toml")]);
    }

    #[test]
    fn root_package_and_strict_validation() {
        let f = Fixture::new();
        let base = "[workspace.metadata.winelib]\nabi='dual'\n[package.metadata.winelib]\n";
        let path = f.write("", &format!("{base}abi='win32'"));
        let c = load(&path, "host").unwrap();
        assert_eq!(c.abi.as_deref(), Some("i386"));
        assert_eq!(c.manifests, [path]);
        for bad in [
            "abi='i386'",
            "memory='other'",
            "single_file=true",
            "single-file=1",
            "large-address-aware='false'",
            "dll='x'",
            "dll=['x',1]",
            "target=[]",
            "target.other=1",
            "target.other.typo=true",
            "target.other.target={}",
        ] {
            let path = f.write("", &format!("{base}{bad}"));
            let error = load(&path, "host").unwrap_err().to_string();
            assert!(error.contains("package.metadata.winelib"), "{bad}: {error}");
        }
    }
}
