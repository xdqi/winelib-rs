//! Native Winelib PE spec: the import table, PE header and import thunks that
//! winebuild used to generate, emitted as GNU assembly without any Wine tool.
use super::{check, output, relocatable, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs,
    path::Path,
    process::Command,
};
use winelib_bindgen::Target;

/// Thunks required by the clean-room CRT. They always live in `kernel32.dll`
/// under private names, so they never collide with the application's imports.
const CRT_IMPORTS: [(&str, &str); 2] = [
    ("GetCommandLineA", "__winelib_crt_GetCommandLineA"),
    ("ExitProcess", "__winelib_crt_ExitProcess"),
];

/// Group undefined ELF symbols by lowercase DLL and export name. Every thunk
/// is emitted under its own qualified symbol, so two DLLs may export the
/// same name without ambiguity.
pub(crate) fn collect_imports(
    symbols: &BTreeSet<String>,
) -> Result<BTreeMap<String, BTreeMap<String, Vec<String>>>> {
    let mut imports: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    for symbol in symbols {
        let Some((dll, export)) = winelib_bindgen::parse_import(symbol)? else {
            continue;
        };
        let thunks = imports
            .entry(dll.to_ascii_lowercase())
            .or_default()
            .entry(export.to_owned())
            .or_default();
        if !thunks.contains(symbol) {
            thunks.push(symbol.clone());
        }
    }
    let kernel32 = imports.entry("kernel32".into()).or_default();
    for (export, thunk) in CRT_IMPORTS {
        let thunks = kernel32.entry(export.into()).or_default();
        if !thunks.iter().any(|s| s == thunk) {
            thunks.push(thunk.into());
        }
    }
    Ok(imports)
}

/// Render the PE spec as GNU assembly for `target`.
pub(crate) fn render_spec(
    target: Target,
    imports: &BTreeMap<String, BTreeMap<String, Vec<String>>>,
) -> String {
    let x86_64 = matches!(target, Target::X86_64);
    let ptr = if x86_64 { ".quad" } else { ".long" };
    let align = if x86_64 { 8 } else { 4 };
    let mut s = String::new();

    // The loader maps the image at __wine_spec_pe_header and expects the PE
    // headers in the first page after crti.o's reserved space.
    s.push_str("\t.section .init,\"ax\"\n\tjmp 1f\n\t.globl __wine_spec_pe_header\n\t.hidden __wine_spec_pe_header\n__wine_spec_pe_header:\n\t.skip 65536 + 4096\n1:\n\n");
    s.push_str("\t.data\n");
    writeln!(s, "\t.balign {align}").unwrap();
    s.push_str("\t.globl __wine_spec_nt_header\n__wine_spec_nt_header:\n.L__wine_spec_rva_base:\n");
    s.push_str("\t.long 0x4550\n"); // Signature
    s.push_str(if x86_64 {
        "\t.short 0x8664\n"
    } else {
        "\t.short 0x014c\n"
    }); // Machine
    s.push_str("\t.short 0\n"); // NumberOfSections
    s.push_str("\t.long 0\n"); // TimeDateStamp
    s.push_str("\t.long 0, 0\n"); // PointerToSymbolTable, NumberOfSymbols
    s.push_str(if x86_64 {
        "\t.short 240\n"
    } else {
        "\t.short 224\n"
    }); // SizeOfOptionalHeader
    s.push_str(if x86_64 {
        "\t.short 0x0022\n"
    } else {
        "\t.short 0x0102\n"
    }); // Characteristics
    s.push_str(if x86_64 {
        "\t.short 0x020b\n"
    } else {
        "\t.short 0x010b\n"
    }); // Magic
    s.push_str("\t.byte 7, 10\n"); // Linker version
    s.push_str("\t.long 0, 0, 0\n"); // SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData
                                     // On 64-bit the 8-byte entry point expands over BaseOfCode.
    writeln!(s, "\t{ptr} __wine_spec_exe_entry").unwrap(); // AddressOfEntryPoint
    if !x86_64 {
        s.push_str("\t.long 0\n\t.long 0\n"); // BaseOfCode, BaseOfData
    }
    writeln!(s, "\t{ptr} __wine_spec_pe_header").unwrap(); // ImageBase
    s.push_str("\t.long 4096, 4096\n"); // SectionAlignment, FileAlignment
    s.push_str("\t.short 1, 0\n"); // OperatingSystemVersion
    s.push_str("\t.short 0, 0\n"); // ImageVersion
    s.push_str("\t.short 6, 0\n"); // SubsystemVersion
    s.push_str("\t.long 0\n"); // Win32VersionValue
    s.push_str("\t.long _end - .L__wine_spec_rva_base\n"); // SizeOfImage
    s.push_str("\t.long 4096\n"); // SizeOfHeaders
    s.push_str("\t.long 0\n"); // CheckSum
    s.push_str("\t.short 3\n"); // Subsystem: console
    s.push_str("\t.short 0\n"); // DllCharacteristics
    writeln!(s, "\t{ptr} 1048576, 4096").unwrap(); // SizeOfStackReserve, SizeOfStackCommit
    writeln!(s, "\t{ptr} 1048576, 4096").unwrap(); // SizeOfHeapReserve, SizeOfHeapCommit
    s.push_str("\t.long 0\n"); // LoaderFlags
    s.push_str("\t.long 16\n"); // NumberOfRvaAndSizes
    s.push_str("\t.long 0, 0\n"); // DataDirectory[EXPORT]
    s.push_str("\t.long .L__wine_spec_imports - .L__wine_spec_rva_base\n\t.long .L__wine_spec_imports_end - .L__wine_spec_imports\n"); // DataDirectory[IMPORT]
    for _ in 2..16 {
        s.push_str("\t.long 0, 0\n");
    }

    // Import directory: one IMAGE_IMPORT_DESCRIPTOR per DLL.
    s.push_str("\n\t.balign 4\n.L__wine_spec_imports:\n");
    for i in 0..imports.len() {
        writeln!(
            s,
            "\t.long .L__wine_spec_ilt_{i} - .L__wine_spec_rva_base\n\t.long 0, 0\n\t.long .L__wine_spec_dll_{i} - .L__wine_spec_rva_base\n\t.long .L__wine_spec_iat_{i}_0 - .L__wine_spec_rva_base"
        )
        .unwrap();
    }
    s.push_str("\t.long 0, 0, 0, 0, 0\n.L__wine_spec_imports_end:\n");

    // OriginalFirstThunk (read-only) and FirstThunk (the writable IAT).
    writeln!(s, "\n\t.balign {align}").unwrap();
    for (i, exports) in imports.values().enumerate() {
        writeln!(s, ".L__wine_spec_ilt_{i}:").unwrap();
        for j in 0..exports.len() {
            writeln!(
                s,
                "\t{ptr} .L__wine_spec_by_name_{i}_{j} - .L__wine_spec_rva_base"
            )
            .unwrap();
        }
        writeln!(s, "\t{ptr} 0").unwrap();
    }
    writeln!(s, "\n\t.balign {align}").unwrap();
    for (i, exports) in imports.values().enumerate() {
        writeln!(s, ".L__wine_spec_iat_{i}:").unwrap();
        for j in 0..exports.len() {
            writeln!(s, ".L__wine_spec_iat_{i}_{j}:\n\t{ptr} .L__wine_spec_by_name_{i}_{j} - .L__wine_spec_rva_base").unwrap();
        }
        writeln!(s, "\t{ptr} 0").unwrap();
    }

    // DLL names and IMAGE_IMPORT_BY_NAME entries (Hint = 0).
    for (i, dll) in imports.keys().enumerate() {
        writeln!(
            s,
            "\n\t.balign 2\n.L__wine_spec_dll_{i}:\n\t.asciz \"{}.dll\"",
            quoted(dll)
        )
        .unwrap();
    }
    for (i, exports) in imports.values().enumerate() {
        for (j, export) in exports.keys().enumerate() {
            writeln!(
                s,
                "\n\t.balign 2\n.L__wine_spec_by_name_{i}_{j}:\n\t.short 0\n\t.asciz \"{}\"",
                quoted(export)
            )
            .unwrap();
        }
    }

    // Import thunks under the qualified ELF symbols the application references.
    s.push_str("\n\t.text\n");
    if !x86_64 && !imports.is_empty() {
        s.push_str(".L__wine_spec_get_pc_thunk_eax:\n\tmovl (%esp), %eax\n\tret\n");
    }
    for (i, exports) in imports.values().enumerate() {
        for (j, thunks) in exports.values().enumerate() {
            for sym in thunks {
                writeln!(s, "\n\t.balign 16\n\t.globl {sym}\n\t.hidden {sym}\n\t.type {sym}, @function\n{sym}:").unwrap();
                if x86_64 {
                    writeln!(s, "\tjmpq *.L__wine_spec_iat_{i}_{j}(%rip)").unwrap();
                } else {
                    writeln!(s, "\tcall .L__wine_spec_get_pc_thunk_eax\n1:\tjmp *.L__wine_spec_iat_{i}_{j}-1b(%eax)").unwrap();
                }
                writeln!(s, "\t.size {sym}, .-{sym}").unwrap();
            }
        }
    }
    s.push_str("\n\t.section .note.GNU-stack,\"\",@progbits\n");
    s
}

fn quoted(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(b as char),
            _ => write!(out, "\\{:03o}", b).unwrap(),
        }
    }
    out
}

fn is_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Assemble the PE spec and the clean-room CRT, then combine them into `out`.
pub(crate) fn build_spec(
    dir: &Path,
    target: Target,
    entry_o: &Path,
    out: &Path,
    entry_main: &str,
) -> Result<()> {
    if !is_identifier(entry_main) {
        return Err(format!("invalid C identifier {entry_main:?} for the entry point").into());
    }
    let undefined = output(
        Command::new("nm")
            .args(["-g", "-j", "--undefined-only"])
            .arg(entry_o),
    )?;
    let symbols: BTreeSet<String> = String::from_utf8(undefined)?
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    let imports = collect_imports(&symbols)?;

    let spec = dir.join("spec.s");
    let crt = dir.join("crt.c");
    let spec_raw = dir.join("spec_raw.o");
    let crt_o = dir.join("crt.o");
    fs::write(&spec, render_spec(target, &imports))?;
    fs::write(&crt, include_str!("crt.c"))?;
    let mode = match target {
        Target::I386 => ("--32", "-m32"),
        Target::X86_64 => ("--64", "-m64"),
        Target::Aarch64 => return Err("aarch64 does not use native Wine spec assembly".into()),
    };
    check(
        Command::new("as")
            .arg(mode.0)
            .arg("-o")
            .arg(&spec_raw)
            .arg(&spec),
    )?;
    check(
        Command::new("gcc")
            .arg(mode.1)
            .args(["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC"])
            .arg(format!("-DWINELIB_ENTRY_MAIN={entry_main}"))
            .arg("-c")
            .arg(&crt)
            .arg("-o")
            .arg(&crt_o),
    )?;
    check(
        relocatable(target)
            .arg("-o")
            .arg(out)
            .arg(&spec_raw)
            .arg(&crt_o),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn same_export_from_two_dlls_coexists() {
        let imports = collect_imports(&set(&[
            "__winelib_one$foo",
            "__winelib_two$foo",
            "__winelib_WS2_32$socket",
            "socket",
            "__winelib_kernel32$GetCommandLineA",
        ]))
        .unwrap();
        assert_eq!(imports.len(), 4);
        assert_eq!(imports["one"]["foo"], ["__winelib_one$foo"]);
        assert_eq!(imports["two"]["foo"], ["__winelib_two$foo"]);
        assert_eq!(imports["ws2_32"]["socket"], ["__winelib_WS2_32$socket"]);
        // The user's kernel32 import and the private CRT thunk share one IAT slot.
        assert_eq!(
            imports["kernel32"]["GetCommandLineA"],
            [
                "__winelib_kernel32$GetCommandLineA",
                "__winelib_crt_GetCommandLineA"
            ]
        );
        assert_eq!(
            imports["kernel32"]["ExitProcess"],
            ["__winelib_crt_ExitProcess"]
        );
    }

    #[test]
    fn crt_imports_are_always_present() {
        let imports = collect_imports(&BTreeSet::new()).unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports["kernel32"].len(), 2);
    }

    #[test]
    fn malformed_imports_are_rejected() {
        for name in [
            "__winelib_../a$foo",
            "__winelib_$foo",
            "__winelib_a$",
            "__winelib_a$a$b",
        ] {
            assert!(collect_imports(&set(&[name])).is_err(), "{name}");
        }
    }

    #[test]
    fn render_x86_64_spec() {
        let imports = collect_imports(&set(&["__winelib_one$foo", "__winelib_two$foo"])).unwrap();
        let s = render_spec(Target::X86_64, &imports);
        for line in [
            ".section .init,\"ax\"",
            "\t.skip 65536 + 4096",
            "\t.hidden __wine_spec_pe_header",
            "\t.globl __wine_spec_nt_header",
            ".L__wine_spec_rva_base:",
            "\t.balign 8",
            "\t.short 0x8664",
            "\t.short 240",
            "\t.short 0x0022",
            "\t.short 0x020b",
            "\t.quad __wine_spec_exe_entry",
            "\t.quad __wine_spec_pe_header",
            "\t.long _end - .L__wine_spec_rva_base",
            "\t.short 3",
            "\t.quad 1048576, 4096",
            "\t.long 16",
            "\t.long .L__wine_spec_imports - .L__wine_spec_rva_base",
            ".L__wine_spec_imports_end:",
            ".L__wine_spec_ilt_0:",
            ".L__wine_spec_iat_1_0:",
            "\t.quad .L__wine_spec_by_name_1_0 - .L__wine_spec_rva_base",
            ".L__wine_spec_dll_2:\n\t.asciz \"two.dll\"",
            ".L__wine_spec_by_name_1_0:\n\t.short 0\n\t.asciz \"foo\"",
            "\t.hidden __winelib_crt_ExitProcess",
            "\tjmpq *.L__wine_spec_iat_2_0(%rip)",
            "\t.size __winelib_one$foo, .-__winelib_one$foo",
            ".section .note.GNU-stack,\"\",@progbits",
        ] {
            assert!(s.contains(line), "missing {line:?}");
        }
        assert!(!s.contains("get_pc_thunk"));
        assert!(!s.contains("BaseOfData"));
    }

    #[test]
    fn render_i386_spec() {
        let imports = collect_imports(&set(&["__winelib_one$foo"])).unwrap();
        let s = render_spec(Target::I386, &imports);
        for line in [
            "\t.balign 4",
            "\t.short 0x014c",
            "\t.short 224",
            "\t.short 0x0102",
            "\t.short 0x010b",
            "\t.long __wine_spec_exe_entry\n\t.long 0\n\t.long 0",
            "\t.long __wine_spec_pe_header",
            "\t.long 1048576, 4096",
            ".L__wine_spec_ilt_1:\n\t.long .L__wine_spec_by_name_1_0 - .L__wine_spec_rva_base\n\t.long 0",
            ".L__wine_spec_iat_0_0:",
            ".L__wine_spec_get_pc_thunk_eax:\n\tmovl (%esp), %eax\n\tret",
            "\tcall .L__wine_spec_get_pc_thunk_eax\n1:\tjmp *.L__wine_spec_iat_1_0-1b(%eax)",
            ".L__wine_spec_dll_0:\n\t.asciz \"kernel32.dll\"",
        ] {
            assert!(s.contains(line), "missing {line:?}");
        }
        assert!(!s.contains(".quad"));
    }

    #[test]
    fn entry_point_names_are_validated() {
        for good in ["main", "winelib_rust_main", "a_1", "x", "_", "a__b", "a_"] {
            assert!(is_identifier(good), "{good}");
        }
        for bad in ["", "1main", "ma-in", "a b", "main()", "é"] {
            assert!(!is_identifier(bad), "{bad}");
        }
    }
}
