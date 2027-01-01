//! End-to-end callback discovery and startup pairing. The CLI builds real
//! cdylibs and PE32 bridges; each invocation uses a separate disposable prefix.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

const CLI: &str = env!("CARGO_BIN_EXE_cargo-winelib");
const EXE: &str = "i386-windows/paired.exe";
const DLL: &str = "i386-windows/winelib_bridge.dll";
const ELF: &str = "x86_64-unix/winelib_bridge.so";
const SINGLE: &str = "paired.dll";
const MARKER: &str = "paired main entered";

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Fixture {
    fn new() -> Self {
        let dir = Path::new(CLI)
            .parent()
            .unwrap()
            .join(format!("manifest-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let fixture = Self(dir.clone());
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        fs::create_dir_all(dir.join("other/src")).unwrap();
        fs::create_dir(dir.join("src")).unwrap();
        let runtime = format!(
            "winelib = {{ path = {:?}, features = ['wow64'] }}",
            repo.join("winelib")
        );
        fs::write(
            dir.join("Cargo.toml"),
            format!(
                r#"
[workspace]
[package]
name = "paired"
version = "0.0.0"
edition = "2021"
[lib]
crate-type = ["cdylib"]
[dependencies]
{runtime}
other = {{ path = "other" }}
[build-dependencies]
winelib-bindgen = {{ path = {:?} }}
[profile.release]
lto = "fat"
"#,
                repo.join("winelib-bindgen")
            ),
        )
        .unwrap();
        fs::write(
            dir.join("other/Cargo.toml"),
            format!(
                r#"
[package]
name = "other"
version = "0.0.0"
edition = "2021"
[dependencies]
{runtime}
"#
            ),
        )
        .unwrap();
        fs::write(
            dir.join("build.rs"),
            r#"
fn main() {
    winelib_bindgen::wow64_app().bindings("windows",
        winelib_bindgen::builder().filters(["GetCurrentThreadId"])).write();
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("other/src/lib.rs"),
            r#"
#[winelib::callback]
pub fn same(x: u32) -> u32 { x }
"#,
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            r#"
use winelib::wow64::Callback32;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
static DATA: AtomicUsize = AtomicUsize::new(17);
static BSS: AtomicUsize = AtomicUsize::new(0);
static RELOCATED: &AtomicUsize = &DATA;
#[used]
#[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
#[cfg_attr(not(target_os = "macos"), unsafe(link_section = ".init_array"))]
static EARLY: extern "C" fn() = {
    extern "C" fn before() {
        assert!(!winelib::thread::active());
        assert_eq!(DATA.swap(39, SeqCst), 17);
        assert_eq!(BSS.fetch_add(1, SeqCst), 0);
    }
    before
};
#[winelib::callback]
fn same(x: u32) -> u32 { x }
#[winelib::callback]
fn retained(_: usize) {}
#[winelib::main]
fn main() {
    println!("paired main entered");
    assert_eq!(BSS.swap(42, SeqCst), 1);
    assert_eq!(DATA.swap(43, SeqCst), 39);
    let relocated = unsafe { std::ptr::read_volatile(&RELOCATED) };
    assert!(std::ptr::eq(relocated, &DATA));
    assert_eq!(relocated.load(SeqCst), 43);
    if cfg!(winelib_memory="low31") {
        for cell in [&BSS, &DATA] {
            assert!(std::ptr::from_ref(cell).addr() <= i32::MAX as usize);
        }
    }
    type Entry = Callback32<fn(u32) -> u32>;
    let first: Entry = winelib::abi(same);
    let again: Entry = winelib::abi(Some(same));
    let second: Entry = winelib::abi(other::same);
    let absent: Entry = winelib::abi(None);
    assert!(!first.is_null() && !second.is_null() && absent.is_null());
    assert_eq!(first.addr(), again.addr());
    assert_ne!(first.addr(), second.addr());
}
"#,
        )
        .unwrap();
        fixture
    }

    fn build(&self, memory: &str) -> PathBuf {
        let single = cfg!(target_os = "macos") && matches!(memory, "low31" | "low32");
        let mut cmd = Command::new(CLI);
        cmd.current_dir(&self.0)
            .env("CARGO_TARGET_DIR", self.0.join("out"))
            .args([
                "build",
                "--target",
                "wow64",
                "--memory",
                memory,
                "--release",
            ]);
        if single {
            cmd.arg("--single-elf");
        }
        #[cfg(not(target_os = "macos"))]
        cmd.env("RUSTFLAGS", "-C link-arg=-Wl,--icf=all");
        let result = cmd.output().unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let root = self.0.join("out/winelib/wow64/release/paired");
        if single {
            root.join("single/app")
        } else {
            root.join("app")
        }
    }

    fn copy(&self, app: &Path, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        fs::create_dir_all(dir.join("x86_64-unix")).unwrap();
        fs::create_dir(dir.join("i386-windows")).unwrap();
        for path in [EXE, DLL, ELF, "launch", SINGLE] {
            if app.join(path).is_file() {
                fs::copy(app.join(path), dir.join(path)).unwrap();
            }
        }
        dir
    }
}

fn isolated(app: &Path, exe: &str, reject: Option<&str>) {
    let wine = runtime_wine();
    #[cfg(target_os = "macos")]
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/isolated-run-macos.sh");
    #[cfg(not(target_os = "macos"))]
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/isolated-run.sh");
    let output = Command::new("bash")
        .arg(script)
        .arg(app)
        .args([exe, "wow64"])
        .arg(wine)
        .output()
        .unwrap();
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = match reject {
        None => output.status.success() && text.contains(MARKER) && text.contains("clean-exit"),
        Some(message) => {
            output.status.code() == Some(1) && !text.contains(MARKER) && text.contains(message)
        }
    };
    assert!(
        expected,
        "{} {exe} {:?}: {}\n{text}",
        app.display(),
        reject,
        output.status
    );
}

// Builds need no Wine tools; locate a runtime Wine for the isolated runner.
fn runtime_wine() -> PathBuf {
    if let Some(root) = env::var_os("WINELIB_WINE_ROOT") {
        return PathBuf::from(root);
    }
    let mut loaders: Vec<PathBuf> = env::split_paths(&env::var_os("PATH").unwrap())
        .flat_map(|dir| [dir.join("wine64"), dir.join("wine")])
        .collect();
    #[cfg(target_os = "macos")]
    loaders.extend(
        [
            "/Applications/Wine Devel.app/Contents/Resources/wine/bin/wine",
            "/Applications/Wine Staging.app/Contents/Resources/wine/bin/wine",
            "/Applications/Wine Stable.app/Contents/Resources/wine/bin/wine",
            "/Applications/Wine Crossover.app/Contents/Resources/wine/bin/wine",
        ]
        .map(PathBuf::from),
    );
    loaders.extend([
        Path::new("/opt/wine-devel/bin/wine").to_path_buf(),
        Path::new("/opt/wine-staging/bin/wine").to_path_buf(),
        Path::new("/opt/wine-stable/bin/wine").to_path_buf(),
    ]);
    let loader = loaders
        .into_iter()
        .find(|p| p.is_file())
        .unwrap_or_else(|| Path::new("/usr/lib/wine/wine64").to_path_buf())
        .canonicalize()
        .unwrap();
    // WineHQ: <root>/bin/wine or <root>/lib(w64)/wine/<arch>-unix/wine.
    // Debian: /usr/bin/wine64 (wrapper) or /usr/lib/wine/wine64 -> /usr.
    let mut dir = loader.parent();
    while let Some(current) = dir {
        if current.join("bin").is_dir()
            || current.join("lib/wine").is_dir()
            || current.join("lib64/wine").is_dir()
            || current == Path::new("/usr")
        {
            return current.to_path_buf();
        }
        dir = current.parent();
    }
    loader
}

#[test]
#[ignore = "requires Wine WoW64, MinGW, rust-lld and isolated-run.sh"]
fn staged_manifests_and_constrained_launches() {
    let fixture = Fixture::new();
    let app = fixture.build("mixed");
    let original = fs::read(app.join(DLL)).unwrap();
    // Two identical used callbacks across crates, one unreferenced function
    // and the anchor must survive dead stripping, fat LTO and lld ICF.
    let header = [u32::from_le_bytes(*b"WCB\x01"), 16 + 56 * 4, 4, 48]
        .map(u32::to_le_bytes)
        .concat();
    let offset = original
        .windows(header.len())
        .position(|s| s == header)
        .expect("missing PE manifest");
    let rows = offset + 16;
    let dispatch = rows + 4 * 52;
    let active: Vec<_> = (0..4).filter(|i| original[rows + i * 52] != 0).collect();
    assert_eq!(active.len(), 3);
    let (a, b) = (active[0], active[1]);
    let mut cases = vec![(fixture.copy(&app, "valid"), EXE, None)];
    let reject = Some("WoW64 Rust startup failed");
    for kind in [
        "missing",
        "writable",
        "signature",
        "reordered",
        "dispatch",
        "both-addresses",
    ] {
        let dir = fixture.copy(&app, kind);
        let mut dll = original.clone();
        let mut swap = |start, stride, bytes| {
            for k in 0..bytes {
                dll.swap(start + stride * a + k, start + stride * b + k);
            }
        };
        match kind {
            "missing" => dll[offset..offset + 16].fill(0),
            "writable" => {
                // Set IMAGE_SCN_MEM_WRITE only on the manifest's PE section.
                let u32_at =
                    |at: usize| u32::from_le_bytes(dll[at..at + 4].try_into().unwrap()) as usize;
                let coff = u32_at(0x3c) + 4;
                let sections = u32_at(coff + 2) & 0xffff;
                let table = coff + 20 + (u32_at(coff + 16) & 0xffff);
                let section = (0..sections)
                    .map(|i| table + 40 * i)
                    .find(|&s| {
                        let start = u32_at(s + 20);
                        (start..start + u32_at(s + 16)).contains(&offset)
                    })
                    .unwrap();
                assert_eq!(dll[section + 39] & 0x80, 0);
                dll[section + 39] |= 0x80;
            }
            "signature" => dll[rows + 52 * a + 40] ^= 1,
            "reordered" => swap(rows, 52, 48),
            "dispatch" => swap(dispatch, 4, 4),
            "both-addresses" => {
                swap(dispatch, 4, 4);
                swap(rows + 48, 52, 4);
            }
            _ => unreachable!(),
        }
        fs::write(dir.join(DLL), dll).unwrap();
        cases.push((dir, EXE, reject));
    }
    // A cached rebuild changes only an unreferenced callback identity. Do not
    // let an old PE with equal count and signatures pair with the new ELF.
    let src = fixture.0.join("src/lib.rs");
    fs::write(
        &src,
        fs::read_to_string(&src)
            .unwrap()
            .replace("fn retained", "fn renamed"),
    )
    .unwrap();
    let rebuilt = fixture.build("mixed");
    let stale = fixture.copy(&rebuilt, "stale");
    fs::write(stale.join(DLL), original).unwrap();
    cases.push((stale, EXE, reject));
    // macOS requires --single-elf for constrained low31/low32 bundles. They
    // have no separate launcher, PE bridge or staged ELF to mutate, so launch
    // both constrained executables instead.
    #[cfg(target_os = "macos")]
    for memory in ["low31", "low32"] {
        let app = fixture.build(memory);
        let dir = fixture.copy(&app, memory);
        cases.push((dir, SINGLE, None));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let low = fixture.build("low31");
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        early_loader(&low, &fixture.0);
        let swapped = fixture.copy(&low, "swapped");
        fs::copy(cases[0].0.join(DLL), swapped.join(DLL)).unwrap();
        cases.push((
            swapped,
            "launch",
            Some("missing or substituted application artifacts"),
        ));
        let low = fixture.copy(&low, "constrained");
        cases.push((low.clone(), EXE, reject)); // bypassed launcher
        cases.push((low, "launch", None));
    }
    // Removing the callback-bearing dependency and all local registrations
    // must leave an anchor-only manifest, not an absent or stale section.
    fs::write(
        &src,
        r#"#[winelib::main] fn main() { println!("paired main entered"); }"#,
    )
    .unwrap();
    let empty = fixture.build("mixed");
    let anchor = [u32::from_le_bytes(*b"WCB\x01"), 16 + 56, 1, 48]
        .map(u32::to_le_bytes)
        .concat();
    assert!(fs::read(empty.join(DLL))
        .unwrap()
        .windows(anchor.len())
        .any(|h| h == anchor));
    cases.push((empty, EXE, None));
    for batch in cases.chunks(3) {
        std::thread::scope(|scope| {
            for (dir, exe, reject) in batch {
                scope.spawn(move || isolated(dir, exe, *reject));
            }
        });
    }
}

// Exercise the real sealed launcher and staged ELF under a Linux-only ntdll
// stand-in. This deliberately does not start Wine. The image can be inspected
// between dlopen and entry without injecting fault hooks into production code.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn early_loader(app: &Path, dir: &Path) {
    fs::create_dir(dir.join("x86_64-unix")).unwrap();
    fs::write(
        dir.join("probe.c"),
        r#"
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

extern int winelib_verify_image_v3(const void *, uintptr_t);
void NtCurrentTeb(void) { abort(); }
void NtQuerySystemInformation(void) { abort(); }
void KeUserModeCallback(void) { abort(); }

static unsigned *marker;
__attribute__((constructor)) static void before(void) {
    assert(!winelib_verify_image_v3(before, UINT32_MAX));
    if (!getenv("OCCUPIED")) return;
    marker = mmap((void *)0x31000000, 4096, PROT_READ | PROT_WRITE,
                  MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED_NOREPLACE, -1, 0);
    assert(marker == (void *)0x31000000);
    *marker = 1234;
}
__attribute__((destructor)) static void after(void) {
    if (marker && *marker == 1234) puts("occupied page preserved");
}
void __wine_main(int argc, char **argv) {
    void *app = dlopen("/app/x86_64-unix/winelib_bridge.so", RTLD_NOLOAD | RTLD_NOW);
    assert(app && !marker);
    void *anchor = dlsym(app, "__wine_unix_call_wow64_funcs");
    assert(anchor && winelib_verify_image_v3(anchor, INT32_MAX));
    assert(!winelib_verify_image_v3(before, INT32_MAX));
    const ElfW(Phdr) *ph;
    int count = dlinfo(app, RTLD_DI_PHDR, &ph);
    uintptr_t file = 0, mem = 0;
    for (int i = 0; i < count; ++i) if (ph[i].p_type == PT_LOAD) {
        file = ph[i].p_vaddr + ph[i].p_filesz;
        mem = ph[i].p_vaddr + ph[i].p_memsz;
    }
    assert(mem > file && !winelib_verify_image_v3(anchor, file - 1));
    assert(winelib_verify_image_v3(anchor, (mem - 1) | 4095));
    assert(!winelib_verify_image_v3(anchor, ((mem - 1) | 4095) - 1));
    assert(!mprotect((void *)0x31000000, 4096, PROT_READ | PROT_WRITE));
    assert(!winelib_verify_image_v3(anchor, INT32_MAX));
    puts("entry rechecked");
    exit(0);
}
"#,
    )
    .unwrap();
    let built = Command::new("cc")
        .current_dir(dir)
        .args([
            "-shared",
            "-fPIC",
            "-Wl,-soname,ntdll.so",
            "probe.c",
            "-ldl",
            "-o",
            "x86_64-unix/ntdll.so",
        ])
        .status()
        .unwrap();
    assert!(built.success());
    for occupied in [false, true] {
        let mut cmd = Command::new("bwrap");
        cmd.args([
            "--unshare-all",
            "--die-with-parent",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--ro-bind",
        ])
        .arg(app)
        .args(["/app", "--ro-bind"])
        .arg(dir.join("x86_64-unix"))
        .args(["/stub/x86_64-unix", "--setenv", "WINE_LIBDIR", "/stub"]);
        if occupied {
            cmd.args(["--setenv", "OCCUPIED", "1"]);
        }
        let out = cmd.arg("/app/launch").output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let ok = if occupied {
            out.status.code() == Some(1)
                && stdout.contains("occupied page preserved")
                && stderr.contains("invalid image placement or identity")
        } else {
            out.status.success()
                && stdout.contains("entry rechecked")
                && stderr.contains("unexpected image mapping")
        };
        assert!(ok, "{}: {stdout}\n{stderr}", out.status);
    }
}
