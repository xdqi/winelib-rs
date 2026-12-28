use crate::{calls, guest, lower, valid_name, Target};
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
    guest32: bool,
    wow64: bool,
}

impl Bindgen {
    /// Generate PE32 data layouts for a Linux x86-64 consumer, without imports.
    /// Filters can name types directly or select a function's signature dependencies.
    pub fn guest32(&mut self) -> &mut Self {
        self.guest32 = true;
        self
    }

    /// Generate guest layouts, ELF64 call wrappers and a matching PE32 C dispatcher.
    /// Include the `.pe32.h` output in a MinGW bridge and link its `.pe32.libs`.
    pub fn wow64(&mut self) -> &mut Self {
        self.wow64 = true;
        self
    }

    /// Select a native Win32 function (including its A/W suffix), or a guest type.
    /// Signature dependencies are included automatically.
    pub fn filter(&mut self, name: &str) -> &mut Self {
        self.filters([name])
    }

    /// Add multiple names. Repeated selections are harmless.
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
        if self.guest32 && self.wow64 {
            return Err("choose either guest32 layouts or wow64 calls".into());
        }
        if (self.guest32 || self.wow64) && target != Target::X86_64 {
            return Err("Win32 guest bindings require a Linux x86-64 consumer".into());
        }
        if self.filters.is_empty() {
            return Err("no Win32 names requested".into());
        }
        for name in &self.filters {
            if !valid_name(short_name(name)) {
                return Err(format!("expected a Win32 name, got {name:?}").into());
            }
        }
        let (_, raw) = windows_bindgen::builder()
            .sys()
            .filters(&self.filters)
            .output(output.with_extension("raw.rs"))
            .write_diff();
        if self.guest32 || self.wow64 {
            let mut guest = guest::lower(&raw)?;
            for name in &self.filters {
                if !guest.names.contains(short_name(name)) {
                    return Err(format!("missing {name} for Win32 x86 guest").into());
                }
            }
            let mut changed = false;
            if self.wow64 {
                let requested = self.filters.iter().map(|s| short_name(s)).collect();
                let pe = calls::generate(&mut guest, &requested)?;
                changed |= write_changed(&output.with_extension("pe32.h"), &pe.header)?;
                changed |= write_changed(&output.with_extension("pe32.libs"), &pe.libraries)?;
            }
            // Do not leave stale native import diagnostics if an output is reused.
            write_changed(&output.with_extension("imports.txt"), "")?;
            changed |= write_changed(&output, &guest.code)?;
            return Ok(changed);
        }
        let result = lower(&raw, target)?;
        for name in &self.filters {
            if !result.imports.contains(short_name(name)) {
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

fn short_name(filter: &str) -> &str {
    filter.strip_prefix("Windows.Win32.").unwrap_or(filter)
}

fn write_changed(path: &Path, content: &str) -> io::Result<bool> {
    if fs::read_to_string(path).as_deref().ok() == Some(content) {
        return Ok(false);
    }
    fs::write(path, content)?;
    Ok(true)
}
