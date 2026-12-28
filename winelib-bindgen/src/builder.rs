use crate::{lower, valid_name, Target};
use std::{
    collections::BTreeSet,
    env, fs, io,
    path::{Path, PathBuf},
};

/// Select Win32 functions in `build.rs` and generate bindings for Cargo's target.
///
/// ```no_run
/// println!("cargo::rerun-if-changed=build.rs");
/// winelib_bindgen::builder()
///     .filters(["GetCurrentThreadId", "GetSystemTime"])
///     .write();
/// ```
pub fn builder() -> Bindgen {
    Bindgen::default()
}

/// A `windows-bindgen`-style builder for raw Linux Winelib bindings.
#[derive(Default)]
pub struct Bindgen {
    filters: BTreeSet<String>,
    target: Option<Target>,
    output: Option<PathBuf>,
}

impl Bindgen {
    /// Select a native Win32 function by name, including its A/W suffix.
    /// Signature dependencies are included automatically.
    pub fn filter(&mut self, name: &str) -> &mut Self {
        self.filters([name])
    }

    /// Add multiple function names. Repeated selections are harmless.
    pub fn filters(&mut self, names: impl IntoIterator<Item = impl AsRef<str>>) -> &mut Self {
        self.filters
            .extend(names.into_iter().map(|s| s.as_ref().to_owned()));
        self
    }

    /// Override Cargo's `TARGET` for standalone generation.
    pub fn target(&mut self, target: Target) -> &mut Self {
        self.target = Some(target);
        self
    }

    /// Override the default `OUT_DIR/bindings.rs` output file.
    pub fn output(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.output = Some(path.as_ref().to_owned());
        self
    }

    /// Write the bindings and return whether their contents changed.
    /// Panics on invalid selections, unsupported targets or generation errors.
    #[track_caller]
    pub fn write(&self) -> bool {
        self.try_write()
            .unwrap_or_else(|e| panic!("winelib-bindgen: {e}"))
    }

    fn try_write(&self) -> Result<bool, Box<dyn std::error::Error>> {
        let target = match self.target {
            Some(target) => target,
            None => env::var("TARGET")
                .map_err(|_| "set TARGET or call .target()")?
                .parse()?,
        };
        let output = match &self.output {
            Some(path) => path.clone(),
            None => PathBuf::from(env::var_os("OUT_DIR").ok_or("set OUT_DIR or call .output()")?)
                .join("bindings.rs"),
        };
        if self.filters.is_empty() {
            return Err("no functions requested".into());
        }
        for name in &self.filters {
            if !valid_name(function_name(name)) {
                return Err(format!("expected a Win32 function name, got {name:?}").into());
            }
        }
        let (_, raw) = windows_bindgen::builder()
            .sys()
            .filters(&self.filters)
            .output(output.with_extension("raw.rs"))
            .write_diff();
        let result = lower(&raw, target)?;
        for name in &self.filters {
            if !result.imports.contains(function_name(name)) {
                return Err(format!("missing {name} for {}", target.triple()).into());
            }
        }
        let imports = result
            .libraries
            .iter()
            .map(|lib| format!("-l{lib}\n"))
            .collect::<String>();
        write_changed(&output.with_extension("imports.txt"), &imports)?;
        println!(
            "imports={} abi_sites={} libraries={:?}",
            result.imports.len(),
            result.abi_count,
            result.libraries
        );
        Ok(write_changed(&output, &result.code)?)
    }
}

fn function_name(filter: &str) -> &str {
    filter.strip_prefix("Windows.Win32.").unwrap_or(filter)
}

fn write_changed(path: &Path, content: &str) -> io::Result<bool> {
    if fs::read_to_string(path).as_deref().ok() == Some(content) {
        return Ok(false);
    }
    fs::write(path, content)?;
    Ok(true)
}
