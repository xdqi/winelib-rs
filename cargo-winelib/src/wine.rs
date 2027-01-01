//! Runtime-only Wine discovery for `cargo winelib run`.
//!
//! Nothing here runs at build time. The resolution order mirrors
//! `src/ntdll.h` so that a launcher and its runner always agree:
//! `WINE_LIBDIR` > `WINELIB_WINE_ROOT` > `WINELOADER` (all fail-closed), then
//! `PATH` (per directory), `/opt/wine-devel`, `/opt/wine-staging`,
//! `/opt/wine-stable`, and finally the distribution library directories.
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
    pub loader: PathBuf,
    pub server: PathBuf,
    pub unix_libdir: PathBuf,
}

const OPT_BRANCHES: [&str; 3] = ["/opt/wine-devel", "/opt/wine-staging", "/opt/wine-stable"];

#[cfg(target_os = "macos")]
const MACOS_BUNDLES: [&str; 4] = [
    "/Applications/Wine Devel.app/Contents/Resources/wine",
    "/Applications/Wine Staging.app/Contents/Resources/wine",
    "/Applications/Wine Stable.app/Contents/Resources/wine",
    "/Applications/Wine Crossover.app/Contents/Resources/wine",
];

fn is_file(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file())
}

fn executable(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

fn is_64_bit(target: &str) -> bool {
    target != "i386"
}

fn arch_unix_for(host_aarch64: bool, target: &str) -> &'static str {
    if !is_64_bit(target) {
        "i386-unix"
    } else if host_aarch64 || target == "aarch64" {
        "aarch64-unix"
    } else {
        "x86_64-unix"
    }
}

/// The WineHQ 10 split keeps ELF64 in lib64/wine; i386 goes to lib32/wine.
fn arch_unix(target: &str) -> &'static str {
    arch_unix_for(
        cfg!(all(target_os = "linux", target_arch = "aarch64")),
        target,
    )
}

fn multiarch_for(target: &str) -> &'static str {
    match arch_unix(target) {
        "aarch64-unix" => "lib/aarch64-linux-gnu",
        "i386-unix" => "lib/i386-linux-gnu",
        _ => "lib/x86_64-linux-gnu",
    }
}

fn libdirs(root: &Path, target: &str) -> Vec<PathBuf> {
    let multiarch = multiarch_for(target);
    let wide = if is_64_bit(target) { "lib64" } else { "lib32" };
    [
        PathBuf::from("lib/wine"),
        PathBuf::from(wide).join("wine"),
        PathBuf::from(multiarch).join("wine"),
    ]
    .iter()
    .map(|sub| root.join(sub))
    .collect()
}

fn has_ntdll(libdir: &Path, target: &str) -> bool {
    is_file(&libdir.join(arch_unix(target)).join("ntdll.so"))
}

/// WineHQ 10 ships the PE32 modules in lib/wine while the ELF64 runtime
/// lives in lib64/wine, and Debian splits them across lib directories.
fn has_pe32(root: &Path, unix_libdir: &Path) -> bool {
    let candidates = [
        unix_libdir.to_owned(),
        root.join("lib/wine"),
        root.join("lib/i386-linux-gnu/wine"),
        root.join("lib32/wine"),
    ];
    candidates
        .iter()
        .any(|lib| is_file(&lib.join("i386-windows/ntdll.dll")))
}

fn find_loader(
    root: &Path,
    unix_libdir: &Path,
    target: &str,
    prefer_libdir: bool,
) -> Option<PathBuf> {
    let lib = root.join("lib/wine");
    let internal = unix_libdir.join(arch_unix(target)).join("wine");
    let mut candidates: Vec<PathBuf> = if prefer_libdir {
        vec![internal.clone()]
    } else {
        Vec::new()
    };
    if is_64_bit(target) {
        candidates.extend([
            root.join("bin/wine64"),
            root.join("bin/wine"),
            root.join("bin-wow64/wine"),
            lib.join("wine64"),
            lib.join("wine"),
            internal,
        ]);
    } else {
        candidates.extend([root.join("bin/wine"), lib.join("wine"), internal]);
    }
    candidates.into_iter().find(|p| executable(p))
}

fn find_server(root: &Path) -> Option<PathBuf> {
    let lib = root.join("lib/wine");
    [
        root.join("bin/wineserver"),
        root.join("bin/wineserver64"),
        lib.join("wineserver"),
        lib.join("wineserver64"),
    ]
    .into_iter()
    .find(|p| executable(p))
}

/// Check that `root` and `unix_libdir` hold every runtime file `target` needs.
fn validate_with_libdir(
    root: &Path,
    unix_libdir: PathBuf,
    target: &str,
    prefer_libdir: bool,
) -> Option<Wine> {
    if !has_ntdll(&unix_libdir, target) {
        return None;
    }
    if matches!(target, "wow64" | "dual") && !has_pe32(root, &unix_libdir) {
        return None;
    }
    let loader = find_loader(root, &unix_libdir, target, prefer_libdir)?;
    let server = find_server(root)?;
    Some(Wine {
        root: root.to_owned(),
        loader,
        server,
        unix_libdir,
    })
}

/// Check that `root` holds every runtime file `target` needs.
fn validate(root: &Path, target: &str) -> Option<Wine> {
    let unix_libdir = libdirs(root, target)
        .into_iter()
        .find(|lib| has_ntdll(lib, target))?;
    validate_with_libdir(root, unix_libdir, target, false)
}

/// Strip `/bin`, `/bin-wow64`, `/lib/wine`, `/lib64/wine` or `/lib32/wine`
/// from a loader's directory to obtain the installation prefix (Debian,
/// WineHQ, Proton).
fn loader_root(loader: &Path) -> Option<PathBuf> {
    let dir = loader.parent()?.to_str()?.trim_end_matches('/');
    let dir = if dir.is_empty() { "/" } else { dir };
    [
        "/lib/wine/x86_64-unix",
        "/lib/wine/aarch64-unix",
        "/lib/wine/i386-unix",
        "/lib64/wine/x86_64-unix",
        "/lib64/wine/aarch64-unix",
        "/lib32/wine/i386-unix",
        "/lib/x86_64-linux-gnu/wine/x86_64-unix",
        "/lib/aarch64-linux-gnu/wine/aarch64-unix",
        "/lib/i386-linux-gnu/wine/i386-unix",
        "/lib/x86_64-linux-gnu/wine",
        "/lib/aarch64-linux-gnu/wine",
        "/lib/i386-linux-gnu/wine",
        "/lib/wine",
        "/lib64/wine",
        "/lib32/wine",
        "/bin-wow64",
        "/bin",
    ]
    .iter()
    .find_map(|suffix| dir.strip_suffix(suffix))
    .map(|root| {
        let root = root.trim_end_matches('/');
        PathBuf::from(if root.is_empty() { "/" } else { root })
    })
}

fn from_loader(loader: &Path, target: &str) -> Option<Wine> {
    let real = loader.canonicalize().unwrap_or_else(|_| loader.to_owned());
    let roots = [Some(real.as_path()), Some(loader), None];
    roots
        .iter()
        .flatten()
        .filter_map(|path| loader_root(path))
        .find_map(|root| validate(&root, target))
}

fn require_override<'a>(name: &str, value: Option<&'a OsStr>) -> Result<Option<&'a OsStr>> {
    match value {
        Some(v) if v.is_empty() => Err(Box::<dyn std::error::Error>::from(format!(
            "{name} is empty"
        ))),
        other => Ok(other),
    }
}

/// Derive the prefix from a libdir such as `<root>/lib64/wine`.
fn libdir_root(libdir: &Path, target: &str) -> Result<PathBuf> {
    let dir = libdir.to_str().ok_or("WINE_LIBDIR is not valid UTF-8")?;
    let dir = dir.trim_end_matches('/');
    let wide = if is_64_bit(target) { "lib64" } else { "lib32" };
    let multiarch = multiarch_for(target);
    let root = [
        format!("/{wide}/wine"),
        format!("/{multiarch}/wine"),
        "/lib/wine".to_owned(),
    ]
    .iter()
    .find_map(|suffix| dir.strip_suffix(suffix))
    .ok_or_else(|| {
        format!(
            "{} is not a Wine library directory of the form <prefix>/lib/wine, <prefix>/{wide}/wine or <prefix>/{multiarch}/wine",
            libdir.display()
        )
    })?;
    let root = root.trim_end_matches('/');
    Ok(PathBuf::from(if root.is_empty() { "/" } else { root }))
}

fn from_libdir(libdir: &Path, root: Option<&OsStr>, target: &str) -> Result<Wine> {
    if !has_ntdll(libdir, target) {
        return Err(format!(
            "WINE_LIBDIR={} has no {}/ntdll.so",
            libdir.display(),
            arch_unix(target)
        )
        .into());
    }
    let root = root.map(Path::new).map_or_else(
        || {
            libdir_root(libdir, target).map_err(|e| {
                Box::<dyn std::error::Error>::from(format!("{e} (set {ROOT} for a custom layout)"))
            })
        },
        |explicit| Ok(explicit.to_owned()),
    )?;
    let wine = validate_with_libdir(&root, libdir.to_owned(), target, true).ok_or_else(|| {
        let missing = if matches!(target, "wow64" | "dual") {
            "runtime loader, wineserver or PE32 modules"
        } else {
            "runtime loader or wineserver"
        };
        format!(
            "Wine installation {} has no {missing} for {target}",
            root.display()
        )
    })?;
    // A libdir outside the declared prefix would mix two installations.
    {
        let real_libdir = libdir.canonicalize()?;
        let real_root = root.canonicalize()?;
        if !real_libdir.starts_with(&real_root) {
            return Err(format!(
                "WINE_LIBDIR={} resolves outside Wine installation {}",
                libdir.display(),
                root.display()
            )
            .into());
        }
    }
    Ok(wine)
}

fn select(
    libdir: Option<&OsStr>,
    root: Option<&OsStr>,
    loader: Option<&OsStr>,
    path: &OsStr,
    target: &str,
) -> Result<Wine> {
    #[cfg(target_os = "macos")]
    let opt: Vec<PathBuf> = OPT_BRANCHES
        .iter()
        .chain(MACOS_BUNDLES.iter())
        .map(PathBuf::from)
        .collect();
    #[cfg(not(target_os = "macos"))]
    let opt: Vec<PathBuf> = OPT_BRANCHES.iter().map(PathBuf::from).collect();
    select_in(
        libdir,
        root,
        loader,
        path,
        target,
        &opt,
        &[PathBuf::from("/usr")],
    )
}

/// `opt` and `distro` list installation prefixes to try after `PATH`.
fn select_in(
    libdir: Option<&OsStr>,
    root: Option<&OsStr>,
    loader: Option<&OsStr>,
    path: &OsStr,
    target: &str,
    opt: &[PathBuf],
    distro: &[PathBuf],
) -> Result<Wine> {
    if let Some(libdir) = require_override("WINE_LIBDIR", libdir)? {
        let root = require_override(ROOT, root)?;
        return from_libdir(Path::new(libdir), root, target);
    }
    if let Some(root) = require_override(ROOT, root)? {
        let root = Path::new(root);
        return validate(root, target).ok_or_else(|| {
            format!(
                "{ROOT}={} has no {target} Wine runtime ({}/ntdll.so, loader, wineserver)",
                root.display(),
                arch_unix(target)
            )
            .into()
        });
    }
    if let Some(loader) = require_override("WINELOADER", loader)? {
        return from_loader(Path::new(loader), target).ok_or_else(|| {
            format!(
                "WINELOADER={} does not belong to a Wine installation with a {target} runtime",
                Path::new(loader).display()
            )
            .into()
        });
    }
    let names: &[&str] = if is_64_bit(target) {
        &["wine64", "wine"]
    } else {
        &["wine"]
    };
    // Within one directory wine64 wins; a prepended directory wins over any
    // later one, so a Wine 12 prefix holding only `wine` is honoured.
    for dir in env::split_paths(path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in names {
            let candidate = dir.join(name);
            if !executable(&candidate) {
                continue;
            }
            if let Some(wine) = from_loader(&candidate, target) {
                return Ok(wine);
            }
        }
    }
    for prefix in opt.iter().chain(distro) {
        if let Some(wine) = validate(prefix, target) {
            return Ok(wine);
        }
    }
    #[cfg(target_os = "macos")]
    let missing = format!(
        "no Wine {target} runtime found on PATH or under /opt/wine-{{devel,staging,stable}}, /Applications/Wine *.app and the system library directories; set {ROOT} or WINE_LIBDIR"
    );
    #[cfg(not(target_os = "macos"))]
    let missing = format!(
        "no Wine {target} runtime found on PATH or under /opt/wine-{{devel,staging,stable}} and the system library directories; set {ROOT} or WINE_LIBDIR"
    );
    Err(missing.into())
}

impl Wine {
    /// Discover a runtime-only Wine installation for `cargo winelib run`.
    /// `target` is `"x86_64"`, `"i386"`, `"wow64"`, or `"dual"`.
    pub fn discover_runtime(target: &str) -> Result<Self> {
        select(
            env::var_os("WINE_LIBDIR").as_deref(),
            env::var_os(ROOT).as_deref(),
            env::var_os("WINELOADER").as_deref(),
            &env::var_os("PATH").unwrap_or_default(),
            target,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    struct Layout(PathBuf);

    impl Drop for Layout {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn layout(name: &str) -> Layout {
        let dir = env::temp_dir().join(format!("winelib-runtime-{name}-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Layout(dir.canonicalize().unwrap())
    }

    fn tool(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, "").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }

    /// WineHQ 10: ELF64 in lib64/wine, PE32 in lib/wine, bin/wine64.
    fn winehq10(root: &Path) {
        tool(&root.join("bin/wine64"));
        tool(&root.join("bin/wineserver"));
        touch(&root.join("lib64/wine/x86_64-unix/ntdll.so"));
        touch(&root.join("lib/wine/i386-windows/ntdll.dll"));
    }

    /// Wine 12 / Proton: one lib/wine, no wine64 or wineboot at all.
    fn unified(root: &Path) {
        tool(&root.join("bin/wine"));
        tool(&root.join("bin/wineserver"));
        touch(&root.join("lib/wine/x86_64-unix/ntdll.so"));
        touch(&root.join("lib/wine/x86_64-unix/wine-preloader"));
        touch(&root.join("lib/wine/i386-windows/ntdll.dll"));
    }

    /// Debian: loaders in /usr/lib/wine, ELF libraries in the multiarch dir.
    fn debian(root: &Path) {
        tool(&root.join("lib/wine/wine64"));
        tool(&root.join("lib/wine/wineserver64"));
        touch(&root.join("lib/x86_64-linux-gnu/wine/x86_64-unix/ntdll.so"));
        touch(&root.join("lib/wine/i386-windows/ntdll.dll"));
    }

    /// WINELIB_WINE_ROOT pointing at a fixture prefix; no host Wine is consulted.
    fn discover(root: &Path, target: &str) -> Result<Wine> {
        select(None, Some(root.as_os_str()), None, OsStr::new(""), target)
    }

    /// Like the production `select`, but never touches the host's /opt or /usr.
    fn select(
        libdir: Option<&OsStr>,
        root: Option<&OsStr>,
        loader: Option<&OsStr>,
        path: &OsStr,
        target: &str,
    ) -> Result<Wine> {
        select_in(libdir, root, loader, path, target, &[], &[])
    }

    #[test]
    fn winehq10_split_layout() {
        let l = layout("winehq10");
        winehq10(&l.0);
        for target in ["x86_64", "wow64", "dual"] {
            let wine = discover(&l.0, target).unwrap();
            assert_eq!(wine.unix_libdir, l.0.join("lib64/wine"));
            assert_eq!(wine.loader, l.0.join("bin/wine64"));
            assert_eq!(wine.server, l.0.join("bin/wineserver"));
        }
        // No ELF32 runtime anywhere: native i386 cannot run.
        assert!(discover(&l.0, "i386").is_err());
        touch(&l.0.join("lib/wine/i386-unix/ntdll.so"));
        tool(&l.0.join("lib/wine/wine"));
        assert_eq!(
            discover(&l.0, "i386").unwrap().unix_libdir,
            l.0.join("lib/wine")
        );
        // wineboot and build tools are never required.
        assert!(!l.0.join("bin/wineboot").exists());
    }

    #[test]
    fn unified_layout_needs_no_wine64_or_wineboot() {
        let l = layout("unified");
        unified(&l.0);
        for target in ["x86_64", "wow64", "dual"] {
            let wine = discover(&l.0, target).unwrap();
            assert_eq!(wine.unix_libdir, l.0.join("lib/wine"));
            assert_eq!(wine.loader, l.0.join("bin/wine"));
        }
        // A missing PE32 runtime only affects WoW64.
        fs::remove_file(l.0.join("lib/wine/i386-windows/ntdll.dll")).unwrap();
        assert!(discover(&l.0, "x86_64").is_ok());
        assert!(discover(&l.0, "wow64").is_err());
        // WineHQ 10 keeps PE32 modules in a sibling lib directory.
        fs::create_dir_all(l.0.join("lib32/wine")).unwrap();
        assert!(discover(&l.0, "dual").is_err());
        touch(&l.0.join("lib32/wine/i386-windows/ntdll.dll"));
        discover(&l.0, "dual").unwrap();
    }

    #[test]
    fn debian_multiarch_layout() {
        let l = layout("debian");
        debian(&l.0);
        let wine = discover(&l.0, "x86_64").unwrap();
        assert_eq!(wine.unix_libdir, l.0.join("lib/x86_64-linux-gnu/wine"));
        assert_eq!(wine.loader, l.0.join("lib/wine/wine64"));
        assert_eq!(wine.server, l.0.join("lib/wine/wineserver64"));
        assert!(discover(&l.0, "dual").is_ok());
        let libdir = l.0.join("lib/x86_64-linux-gnu/wine");
        let by_libdir = select(
            Some(libdir.as_os_str()),
            None,
            None,
            OsStr::new(""),
            "x86_64",
        )
        .unwrap();
        assert_eq!(by_libdir.root, l.0);
        assert_eq!(by_libdir.unix_libdir, libdir);
    }

    #[test]
    fn libdir_error_only_mentions_pe32_when_required() {
        let l = layout("libdir-message");
        let libdir = l.0.join("custom/wine");
        touch(&libdir.join("x86_64-unix/ntdll.so"));
        tool(&l.0.join("bin/wineserver"));
        let error = |target| {
            select(
                Some(libdir.as_os_str()),
                Some(l.0.as_os_str()),
                None,
                OsStr::new(""),
                target,
            )
            .err()
            .unwrap()
            .to_string()
        };
        let native = error("x86_64");
        assert!(!native.contains("PE32"), "{native}");
        let wow64 = error("wow64");
        assert!(wow64.contains("PE32"), "{wow64}");
    }

    #[test]
    fn overrides_fail_closed() {
        let l = layout("override");
        unified(&l.0);
        let on_path = env::join_paths([l.0.join("bin")]).unwrap();
        assert!(select(None, None, None, &on_path, "x86_64").is_ok());

        let empty = Some(OsStr::new(""));
        assert!(select(empty, None, None, &on_path, "x86_64").is_err());
        assert!(select(None, empty, None, &on_path, "x86_64").is_err());
        assert!(select(None, None, empty, &on_path, "x86_64").is_err());

        let missing = Some(OsStr::new("/nonexistent/wine"));
        assert!(select(missing, None, None, &on_path, "x86_64").is_err());
        assert!(select(None, missing, None, &on_path, "x86_64").is_err());
        assert!(select(None, None, missing, &on_path, "x86_64").is_err());

        // An existing but foreign libdir or loader never falls back to PATH.
        let other = layout("override-other");
        unified(&other.0);
        assert!(select(
            Some(other.0.join("bin").as_os_str()),
            None,
            None,
            &on_path,
            "x86_64"
        )
        .is_err());
        assert!(select(
            None,
            Some(other.0.join("bin").as_os_str()),
            None,
            &on_path,
            "x86_64"
        )
        .is_err());
        assert!(select(
            None,
            None,
            Some(l.0.join("lib/wine").as_os_str()),
            &on_path,
            "x86_64"
        )
        .is_err());
        // A prefix lacking the target's runtime is not skipped either.
        let only32 = layout("override-32");
        touch(&only32.0.join("lib/wine/i386-unix/ntdll.so"));
        tool(&only32.0.join("lib/wine/wine"));
        tool(&only32.0.join("bin/wineserver"));
        assert!(select(None, Some(only32.0.as_os_str()), None, &on_path, "x86_64").is_err());
        assert!(select(
            Some(only32.0.join("lib/wine").as_os_str()),
            Some(only32.0.as_os_str()),
            None,
            OsStr::new(""),
            "i386"
        )
        .is_ok());

        // WINE_LIBDIR must resolve inside WINELIB_WINE_ROOT when both are set.
        let libdir = l.0.join("lib/wine");
        assert!(select(
            Some(libdir.as_os_str()),
            Some(l.0.as_os_str()),
            None,
            OsStr::new(""),
            "x86_64"
        )
        .is_ok());
        assert!(select(
            Some(libdir.as_os_str()),
            Some(other.0.as_os_str()),
            None,
            OsStr::new(""),
            "x86_64"
        )
        .is_err());
    }

    #[test]
    fn path_is_scanned_per_directory() {
        let first = layout("path-first");
        unified(&first.0);
        let second = layout("path-second");
        winehq10(&second.0);
        let a = first.0.join("bin");
        let b = second.0.join("bin");
        for (path, expected) in [
            (env::join_paths([&a, &b]).unwrap(), &first.0),
            (env::join_paths([&b, &a]).unwrap(), &second.0),
        ] {
            let wine = select(None, None, None, &path, "x86_64").unwrap();
            assert_eq!(wine.root, *expected);
        }
        // A wrapper script whose prefix lacks the runtime is skipped.
        let wrapper = layout("path-wrapper");
        tool(&wrapper.0.join("bin/wine"));
        let path = env::join_paths([wrapper.0.join("bin"), b]).unwrap();
        assert_eq!(
            select(None, None, None, &path, "x86_64").unwrap().root,
            second.0
        );
        // A pure WoW64 prefix has no ELF32 runtime: native i386 keeps scanning.
        let i386 = layout("path-i386");
        touch(&i386.0.join("lib/wine/i386-unix/ntdll.so"));
        tool(&i386.0.join("bin/wine"));
        tool(&i386.0.join("bin/wineserver"));
        let path = env::join_paths([a, i386.0.join("bin")]).unwrap();
        assert_eq!(
            select(None, None, None, &path, "i386").unwrap().root,
            i386.0
        );
        assert!(select(None, None, None, OsStr::new(""), "x86_64").is_err());
    }

    #[test]
    fn path_wins_over_winehq_branches() {
        // Wine 12's internal loader lives beside ntdll.so and also resolves.
        let on_path = layout("opt-path");
        unified(&on_path.0);
        let devel = layout("opt-devel");
        winehq10(&devel.0);
        let branches: Vec<PathBuf> = [devel.0.clone()].to_vec();
        assert_eq!(
            select_in(
                None,
                None,
                None,
                &env::join_paths([on_path.0.join("bin")]).unwrap(),
                "x86_64",
                &branches,
                &[],
            )
            .unwrap()
            .root,
            on_path.0
        );
    }

    #[test]
    fn devel_staging_stable_then_distro_order() {
        let dirs: Vec<Layout> = [
            "order-devel",
            "order-staging",
            "order-stable",
            "order-distro",
        ]
        .iter()
        .map(|name| {
            let l = layout(name);
            unified(&l.0);
            l
        })
        .collect();
        let roots: Vec<PathBuf> = dirs.iter().map(|l| l.0.clone()).collect();
        let pick = |branches: &[PathBuf], distro: &[PathBuf]| {
            select_in(None, None, None, OsStr::new(""), "x86_64", branches, distro)
                .unwrap()
                .root
        };
        assert_eq!(pick(&roots[..3], &roots[3..]), roots[0]);
        assert_eq!(pick(&roots[1..3], &roots[3..]), roots[1]);
        assert_eq!(pick(&roots[2..3], &roots[3..]), roots[2]);
        assert_eq!(pick(&[], &roots[3..]), roots[3]);
        // An incomplete earlier branch is skipped in favour of a later one.
        fs::remove_file(roots[0].join("bin/wineserver")).unwrap();
        assert_eq!(pick(&roots[..3], &roots[3..]), roots[1]);
        assert!(select_in(None, None, None, OsStr::new(""), "x86_64", &[], &[]).is_err());
    }

    #[test]
    fn loader_symlinks_resolve_to_the_prefix() {
        let l = layout("symlink");
        unified(&l.0);
        let aliases = layout("symlink-alias");
        symlink(l.0.join("bin/wine"), aliases.0.join("wine")).unwrap();
        let wine = from_loader(&aliases.0.join("wine"), "x86_64").unwrap();
        assert_eq!(wine.root, l.0);
        // Wine 12's internal loader sits beside ntdll.so.
        let internal = l.0.join("lib/wine/x86_64-unix/wine");
        touch(&internal);
        fs::set_permissions(&internal, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            from_loader(&internal, "x86_64").unwrap().unix_libdir,
            l.0.join("lib/wine")
        );
    }

    #[test]
    fn custom_libdir_with_explicit_root_and_override_precedence() {
        let custom = layout("custom-libdir");
        let libdir = custom.0.join("custom/wine");
        touch(&libdir.join("x86_64-unix/ntdll.so"));
        touch(&libdir.join("i386-windows/ntdll.dll"));
        tool(&custom.0.join("bin/wine"));
        tool(&custom.0.join("bin/wineserver"));
        // Without WINELIB_WINE_ROOT the non-standard libdir cannot derive a prefix.
        assert!(select(
            Some(libdir.as_os_str()),
            None,
            None,
            OsStr::new(""),
            "x86_64"
        )
        .is_err());
        // With WINELIB_WINE_ROOT it validates against the chosen libdir directly,
        // even when no standard lib/wine directory exists, and ignores an empty
        // lower-precedence WINELOADER.
        for target in ["x86_64", "wow64", "dual"] {
            let wine = select(
                Some(libdir.as_os_str()),
                Some(custom.0.as_os_str()),
                Some(OsStr::new("")),
                OsStr::new(""),
                target,
            )
            .unwrap();
            assert_eq!(wine.root, custom.0);
            assert_eq!(wine.unix_libdir, libdir);
        }
        // WINELIB_WINE_ROOT also takes precedence over an empty WINELOADER.
        let standard = layout("root-precedence");
        unified(&standard.0);
        let wine = select(
            None,
            Some(standard.0.as_os_str()),
            Some(OsStr::new("")),
            OsStr::new(""),
            "x86_64",
        )
        .unwrap();
        assert_eq!(wine.root, standard.0);
    }

    #[test]
    fn proton_bin_wow64_and_empty_path_segments() {
        let proton = layout("proton-wow64");
        tool(&proton.0.join("bin-wow64/wine"));
        tool(&proton.0.join("bin/wineserver"));
        touch(&proton.0.join("lib/wine/x86_64-unix/ntdll.so"));
        touch(&proton.0.join("lib/wine/i386-windows/ntdll.dll"));
        for target in ["x86_64", "wow64", "dual"] {
            let wine = discover(&proton.0, target).unwrap();
            assert_eq!(wine.loader, proton.0.join("bin-wow64/wine"));
        }
        assert!(discover(&proton.0, "i386").is_err());
        // WINELOADER and PATH with empty segments resolve bin-wow64 cleanly.
        let by_loader = select(
            None,
            None,
            Some(proton.0.join("bin-wow64/wine").as_os_str()),
            OsStr::new(""),
            "wow64",
        )
        .unwrap();
        assert_eq!(by_loader.root, proton.0);
        let path = format!(":{}::", proton.0.join("bin-wow64").display());
        let by_path = select(None, None, None, OsStr::new(&path), "x86_64").unwrap();
        assert_eq!(by_path.root, proton.0);
    }

    #[test]
    fn macos_app_bundle_and_homebrew_symlink() {
        let l = layout("macos-bundle");
        let bundle_root = l.0.join("Wine Stable.app/Contents/Resources/wine");
        unified(&bundle_root);

        // Bundle prefix layout resolves cleanly for wow64.
        let by_bundle = select_in(
            None,
            None,
            None,
            OsStr::new(""),
            "wow64",
            std::slice::from_ref(&bundle_root),
            &[],
        )
        .unwrap();
        assert_eq!(by_bundle.root, bundle_root);
        assert_eq!(by_bundle.loader, bundle_root.join("bin/wine"));
        assert_eq!(by_bundle.server, bundle_root.join("bin/wineserver"));
        assert_eq!(by_bundle.unix_libdir, bundle_root.join("lib/wine"));

        // Explicit WINELIB_WINE_ROOT against the bundle Resources/wine works directly.
        let by_root = discover(&bundle_root, "wow64").unwrap();
        assert_eq!(by_root.root, bundle_root);

        // A Homebrew-style symlink on PATH resolves back to the app bundle root.
        let homebrew_bin = l.0.join("homebrew/bin");
        fs::create_dir_all(&homebrew_bin).unwrap();
        symlink(bundle_root.join("bin/wine"), homebrew_bin.join("wine")).unwrap();
        let by_symlink = select(None, None, None, homebrew_bin.as_os_str(), "wow64").unwrap();
        assert_eq!(by_symlink.root, bundle_root);
        assert_eq!(by_symlink.loader, bundle_root.join("bin/wine"));
        assert_eq!(by_symlink.unix_libdir, bundle_root.join("lib/wine"));
    }

    #[test]
    fn aarch64_unix_and_debian_multiarch_discovery() {
        let l = layout("aarch64-wine");
        let libdir = l.0.join("lib/aarch64-linux-gnu/wine");
        touch(&libdir.join("aarch64-unix/ntdll.so"));
        tool(&l.0.join("bin/wine"));
        tool(&l.0.join("bin/wineserver"));
        let wine = discover(&l.0, "aarch64").unwrap();
        assert_eq!(wine.root, l.0);
        assert_eq!(wine.unix_libdir, libdir);
        let by_libdir = select(
            Some(libdir.as_os_str()),
            None,
            None,
            OsStr::new(""),
            "aarch64",
        )
        .unwrap();
        assert_eq!(by_libdir.root, l.0);
        assert_eq!(by_libdir.unix_libdir, libdir);
    }
}
