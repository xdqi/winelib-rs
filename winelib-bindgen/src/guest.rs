//! Select PE32 declarations but emit only data that an ELF64 process can store.
pub(crate) use crate::projection::Mode;
use crate::projection::Types;
use crate::{render, Import, Target};
use std::collections::BTreeSet;
use syn::{parse_quote, Attribute, Field, Item};

// The consumer is x86-64. Leaving a selected x86 cfg in the output would
// silently discard that definition when rustc compiles the guest records.
fn select(attrs: &mut Vec<Attribute>) -> Result<bool, String> {
    let enabled = Target::I386.enabled(attrs)?;
    attrs.retain(|a| !a.path().is_ident("cfg"));
    Ok(enabled)
}

fn fields(fields: &mut syn::punctuated::Punctuated<Field, syn::Token![,]>) -> Result<(), String> {
    for mut field in std::mem::take(fields) {
        if select(&mut field.attrs)? {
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

pub(super) fn lower(raw: &str, mode: Mode) -> Result<Guest, String> {
    lower_with_sdk(raw, mode, &BTreeSet::new())
}

pub(super) fn lower_with_sdk(
    raw: &str,
    mode: Mode,
    records: &BTreeSet<String>,
) -> Result<Guest, String> {
    let mut file = syn::parse_file(raw).map_err(|e| e.to_string())?;
    let mut names = BTreeSet::new();
    let mut imports = Vec::new();
    for mut item in std::mem::take(&mut file.items) {
        let name = match &mut item {
            Item::Macro(m) if m.mac.path == parse_quote!(windows_link::link) => {
                if select(&mut m.attrs)? {
                    let import = m.mac.parse_body::<Import>().map_err(|e| e.to_string())?;
                    names.insert(import.sig.ident.to_string());
                    imports.push(import);
                }
                continue;
            }
            Item::Struct(s) => {
                if !select(&mut s.attrs)? {
                    continue;
                }
                match &mut s.fields {
                    syn::Fields::Named(f) => fields(&mut f.named)?,
                    syn::Fields::Unnamed(f) => fields(&mut f.unnamed)?,
                    syn::Fields::Unit => (),
                }
                &s.ident
            }
            Item::Union(u) => {
                if !select(&mut u.attrs)? {
                    continue;
                }
                fields(&mut u.fields.named)?;
                &u.ident
            }
            Item::Type(t) => {
                if !select(&mut t.attrs)? {
                    continue;
                }
                &t.ident
            }
            // Keep sys zero initializers, but not host pointer helpers or constants.
            Item::Impl(i) => {
                if select(&mut i.attrs)?
                    && i.trait_
                        .as_ref()
                        .is_some_and(|(_, p, _)| p.is_ident("Default"))
                {
                    file.items.push(item);
                }
                continue;
            }
            Item::Const(_) => continue,
            _ => return Err("unexpected item in guest32 WinMD output".into()),
        };
        names.insert(name.to_string());
        file.items.push(item);
    }
    let types = Types::new(&file.items, mode);
    let (checks, c_checks) =
        crate::layout::checks_with_sdk(&file.items, Target::I386, Some(&types), records)?;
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
    // Natural i64/f64 alignment on x86-64 already matches Windows x86.
    let code = render(file, Target::X86_64);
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
        code.push_str(include_str!("../../winelib/src/error.rs"));
        code.push_str("}\n");
    }
}

pub(super) fn add_pointer(code: &mut String, runtime: bool) {
    add_errors(code, runtime);
    if runtime {
        code.push_str("\n#[allow(unused_imports)] pub use ::winelib::{ConstPtr32, Ptr32};\n");
    } else {
        code.push_str("\n#[allow(dead_code)]\nmod __winelib_guest {\nfn guest_range() -> (usize, usize) { (1, u32::MAX as usize) }\n");
        code.push_str(include_str!("../../winelib/src/wow64/ptr32.rs"));
        code.push_str(include_str!("../../winelib/src/wow64/standalone_ptr.rs"));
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
}
