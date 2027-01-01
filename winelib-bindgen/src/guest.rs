//! Select PE32 or PE64 declarations and lower them for a 64-bit host process.
pub(crate) use crate::projection::Mode;
use crate::projection::Types;
use crate::{render_paired, Import, Paired, Target};
use std::collections::BTreeSet;
use syn::{parse_quote, Attribute, Field, Item};

// The consumer is x86-64. Leaving a selected target cfg in the output would
// silently discard that definition when rustc compiles the guest records.
fn select(attrs: &mut Vec<Attribute>, target: Target) -> Result<bool, String> {
    let enabled = target.enabled(attrs)?;
    attrs.retain(|a| !a.path().is_ident("cfg"));
    Ok(enabled)
}

fn fields(
    fields: &mut syn::punctuated::Punctuated<Field, syn::Token![,]>,
    target: Target,
) -> Result<(), String> {
    for mut field in std::mem::take(fields) {
        if select(&mut field.attrs, target)? {
            fields.push(field);
        }
    }
    Ok(())
}

pub(super) struct Guest {
    pub code: String,
    pub names: BTreeSet<String>,
    pub imports: Vec<Import>,
    pub types: Types,
    pub c_checks: String,
}

#[cfg(test)]
pub(super) fn lower(raw: &str, mode: Mode) -> Result<Guest, String> {
    lower_paired(raw, mode, &BTreeSet::new(), Paired::Pe32)
}

pub(super) fn lower_paired(
    raw: &str,
    mode: Mode,
    records: &BTreeSet<String>,
    width: Paired,
) -> Result<Guest, String> {
    let target = width.target();
    let mut file = syn::parse_file(raw).map_err(|e| e.to_string())?;
    let mut names = BTreeSet::new();
    let mut imports = Vec::new();
    for mut item in std::mem::take(&mut file.items) {
        let name = match &mut item {
            Item::Macro(m) if m.mac.path == parse_quote!(windows_link::link) => {
                if select(&mut m.attrs, target)? {
                    let import = m.mac.parse_body::<Import>().map_err(|e| e.to_string())?;
                    names.insert(import.sig.ident.to_string());
                    imports.push(import);
                }
                continue;
            }
            Item::Struct(s) => {
                if !select(&mut s.attrs, target)? {
                    continue;
                }
                match &mut s.fields {
                    syn::Fields::Named(f) => fields(&mut f.named, target)?,
                    syn::Fields::Unnamed(f) => fields(&mut f.unnamed, target)?,
                    syn::Fields::Unit => (),
                }
                &s.ident
            }
            Item::Union(u) => {
                if !select(&mut u.attrs, target)? {
                    continue;
                }
                fields(&mut u.fields.named, target)?;
                &u.ident
            }
            Item::Type(t) => {
                if !select(&mut t.attrs, target)? {
                    continue;
                }
                &t.ident
            }
            // Keep sys zero initializers, but not host pointer helpers or constants.
            Item::Impl(i) => {
                if select(&mut i.attrs, target)?
                    && i.trait_
                        .as_ref()
                        .is_some_and(|(_, p, _)| p.is_ident("Default"))
                {
                    file.items.push(item);
                }
                continue;
            }
            Item::Const(_) => continue,
            _ => return Err("unexpected item in guest WinMD output".into()),
        };
        names.insert(name.to_string());
        file.items.push(item);
    }
    let types = Types::new(&file.items, mode, width);
    let (checks, c_checks) =
        crate::layout::checks_with_sdk(&file.items, target, Some(&types), records)?;
    if mode == Mode::App {
        crate::projection::helpers(&mut file.items, Some(&types))?;
    }
    for item in &mut file.items {
        match item {
            Item::Struct(s) => {
                for f in &mut s.fields {
                    f.ty = types.stored(&f.ty)?;
                }
            }
            Item::Union(u) => {
                for f in &mut u.fields.named {
                    f.ty = types.stored(&f.ty)?;
                }
            }
            Item::Type(t) => {
                if mode == Mode::App {
                    let name = &t.ident;
                    *t.ty = types.surface(&parse_quote!(#name))?;
                } else {
                    *t.ty = types.stored(&t.ty)?;
                }
            }
            _ => (),
        }
    }
    file.items.extend(checks);
    // Natural i64/f64 alignment on x86-64 already matches Windows x86 and x64.
    let code = render_paired(file, width);
    Ok(Guest {
        code,
        names,
        imports,
        types,
        c_checks,
    })
}

// Standalone output stays self-contained. Application bindings instead share
// the runtime's nominal pointer type across all modules and storage owners.
pub(super) fn add_errors(code: &mut String, runtime: bool) {
    if runtime {
        code.push_str("\npub use ::winelib::error as winelib_error;\n");
    } else {
        code.push_str("\n#[allow(dead_code)]\npub mod winelib_error {\n");
        code.push_str(include_str!("shared/error.rs"));
        code.push_str("}\n");
    }
}

pub(super) fn add_pointer(code: &mut String, runtime: bool) {
    add_errors(code, runtime);
    if runtime {
        code.push_str("\n#[allow(unused_imports)] pub use ::winelib::{ConstPtr32, Ptr32};\n");
    } else {
        code.push_str("\n#[allow(dead_code)]\nmod __winelib_guest {\nfn guest_range() -> (usize, usize) { (1, u32::MAX as usize) }\n");
        code.push_str(include_str!("shared/ptr32.rs"));
        code.push_str(include_str!("shared/standalone_ptr.rs"));
        code.push_str(
            "}\n#[allow(unused_imports)]\npub use self::__winelib_guest::{ConstPtr32, Ptr32};\n",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_field_cfg_and_nested_types_before_host_compilation() {
        let Guest { code, .. } = lower(
            r#"
            #[repr(C, packed(2))]
            pub struct Record {
                #[cfg(target_pointer_width = "32")]
                pub data: [*const *mut usize; 2],
                #[cfg(target_arch = "x86_64")]
                pub disabled: &'static str,
                pub callback: Option<unsafe extern "system" fn(isize)>,
            }
            #[cfg(target_arch = "x86")]
            pub union Value { pub code: unsafe extern "system" fn(), pub offset: isize }
        "#,
            Mode::Layout,
        )
        .unwrap();
        assert!(code.contains("pub data: [ConstPtr32<Ptr32<u32>>; 2]"));
        assert!(code.contains("#[repr(C, packed(2))]"));
        assert!(code.contains("pub callback: u32"));
        assert!(code.contains("pub code: u32"));
        assert!(code.contains("pub offset: i32"));
        assert!(!code.contains("disabled") && !code.contains("#[cfg(target_arch"));
    }

    #[test]
    fn rejects_unsupported_callbacks_and_ambiguous_helpers() {
        for (raw, message) in [
            (
                r#"pub type Hook = unsafe extern "C" fn();"#,
                "callback convention",
            ),
            (
                "pub struct Row { pub __winelib_abi_len: usize }",
                "reserved ABI field",
            ),
            (
                "pub union Value { pub __winelib_align_1: u32 }",
                "reserved ABI field",
            ),
            ("pub type A = B; pub type B = A;", "cyclic WoW64 type alias"),
        ] {
            let error = lower(raw, Mode::App).err().unwrap();
            assert!(error.contains(message), "{raw}: {error}");
        }
    }

    #[test]
    fn rejects_unrecognized_memory_representations() {
        for raw in [
            "pub type Bad = Option<usize>;",
            "pub type Bad = &'static u8;",
            "pub type Bad = [u8; core::mem::size_of::<usize>()];",
            "pub struct Bad { #[cfg(unknown)] pub value: usize }",
            "unexpected!();",
        ] {
            assert!(lower(raw, Mode::Layout).is_err(), "{raw}");
        }
    }

    #[test]
    fn lower_paired_pe64_preserves_64bit_pointers_and_omits_pe32_bounds_checks() {
        let raw = r#"
            #[cfg(target_pointer_width = "32")]
            windows_link::link!("USER32.dll" "system" "GetWindowLongW" fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, index: i32) -> i32);
            #[cfg(target_pointer_width = "64")]
            windows_link::link!("USER32.dll" "system" fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, index: i32) -> isize);
            windows_link::link!("KERNEL32.dll" "system" fn EnumSystemLocalesW(cb: Option<unsafe extern "system" fn(*mut u16) -> i32>, flags: u32) -> i32);
            #[repr(C)]
            pub struct PairRecord {
                pub ptr: *mut u8,
                pub len: usize,
                pub cb: Option<unsafe extern "system" fn(isize) -> usize>,
            }
        "#;
        let mut guest = lower_paired(raw, Mode::App, &BTreeSet::new(), Paired::Pe64).unwrap();
        let requested = BTreeSet::from(["GetWindowLongPtrW", "EnumSystemLocalesW"]);
        let pe = crate::calls::generate(
            &mut guest,
            &requested,
            0,
            &crate::com::Projection::default(),
            Paired::Pe64,
        )
        .unwrap();
        assert!(guest.code.contains("pub ptr: *mut u8"), "{}", guest.code);
        assert!(guest.code.contains("pub len: usize"), "{}", guest.code);
        assert!(
            guest
                .code
                .contains("pub cb: ::winelib::wow64::Callback64<fn(isize) -> usize>"),
            "{}",
            guest.code
        );
        assert!(
            guest
                .code
                .contains("size_of:: < PairRecord > () == 24usize"),
            "{}",
            guest.code
        );
        assert!(
            guest
                .code
                .contains("offset_of!(PairRecord, cb) == 16usize"),
            "{}",
            guest.code
        );
        assert!(
            guest
                .code
                .contains("pub unsafe fn GetWindowLongPtrW(hwnd: *mut core::ffi::c_void, index: i32) -> isize"),
            "{}",
            guest.code
        );
        assert!(
            guest
                .code
                .contains("cb: Option<::winelib::wow64::Token<fn(*mut u16) -> i32>>"),
            "{}",
            guest.code
        );
        assert!(!guest.code.contains("Ptr32") && !guest.code.contains("ConstPtr32"));
        assert!(pe.header.contains("WINELIB_PE64_REPLY_V4"));
        assert!(pe.header.contains("sizeof(void *) == 8"));
        assert!(pe.header.contains("GetWindowLongPtrW((void *)(uintptr_t)words[2], (int32_t)words[3])"));
        assert!(!pe.header.contains("UINT32_MAX"));
        assert!(!pe.header.contains("GetWindowLongW("));
        assert_eq!(pe.libraries, "-lkernel32\n-luser32\n");
    }
}
