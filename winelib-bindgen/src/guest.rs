//! Select PE32 declarations but emit only data that an ELF64 process can store.
use crate::{render, Import, Target};
use std::collections::{BTreeMap, BTreeSet};
use syn::{parse_quote, Attribute, Field, GenericArgument, Item, PathArguments, Type};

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
            rewrite(&mut field.ty)?;
            fields.push(field);
        }
    }
    Ok(())
}

pub(super) fn rewrite(ty: &mut Type) -> Result<(), String> {
    match ty {
        Type::Ptr(pointer) => {
            let elem = &mut *pointer.elem;
            rewrite(elem)?;
            *ty = parse_quote!(Ptr32<#elem>);
        }
        Type::Array(array) if matches!(array.len, syn::Expr::Lit(_)) => rewrite(&mut array.elem)?,
        Type::Paren(paren) => rewrite(&mut paren.elem)?,
        // An address in guest code is never a callable host function pointer.
        Type::BareFn(_) => *ty = parse_quote!(u32),
        Type::Path(path) if path.qself.is_none() => {
            let last = path.path.segments.last().unwrap();
            if last.ident == "Option" {
                // Lower the whole nullable callback, not Option<u32> (eight bytes).
                if let PathArguments::AngleBracketed(args) = &last.arguments {
                    if args.args.len() == 1
                        && matches!(args.args[0], GenericArgument::Type(Type::BareFn(_)))
                    {
                        *ty = parse_quote!(u32);
                        return Ok(());
                    }
                }
                return Err("unsupported guest32 Option type".into());
            }
            if path.path.segments.iter().any(|s| !s.arguments.is_none()) {
                return Err(format!("unsupported generic guest32 type: {ty:?}"));
            }
            if last.ident == "usize" {
                *ty = parse_quote!(u32);
            } else if last.ident == "isize" {
                *ty = parse_quote!(i32);
            }
        }
        _ => return Err(format!("unsupported guest32 type: {ty:?}")),
    }
    Ok(())
}

pub(super) struct Guest {
    pub code: String,
    pub names: BTreeSet<String>,
    pub imports: Vec<Import>,
    // Preserve the pre-lowering aliases: callback slots later become plain u32.
    pub aliases: BTreeMap<String, Type>,
}

pub(super) fn lower(raw: &str) -> Result<Guest, String> {
    let mut file = syn::parse_file(raw).map_err(|e| e.to_string())?;
    let mut names = BTreeSet::new();
    let mut imports = Vec::new();
    let mut aliases = BTreeMap::new();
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
                aliases.insert(t.ident.to_string(), (*t.ty).clone());
                rewrite(&mut t.ty)?;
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
    // Natural i64/f64 alignment on x86-64 already matches Windows x86.
    let code = render(file, Target::X86_64);
    Ok(Guest {
        code,
        names,
        imports,
        aliases,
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
        )
        .unwrap();
        assert!(code.contains("pub data: [Ptr32<Ptr32<u32>>; 2]"));
        assert!(code.contains("#[repr(C, packed(2))]"));
        assert!(code.contains("pub callback: u32"));
        assert!(code.contains("pub code: u32"));
        assert!(code.contains("pub offset: i32"));
        assert!(!code.contains("disabled") && !code.contains("#[cfg(target_arch"));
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
            assert!(lower(raw).is_err(), "{raw}");
        }
    }
}
