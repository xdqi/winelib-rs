//! Static callbacks belong to the binding, not a concrete Rust object. Each
//! face stores the matching Rust trait object after its foreign header.
use super::{base, Interface, Metadata};
use crate::projection::{Mode, Types};
use std::collections::BTreeSet;
use syn::{parse_quote, Ident, Item, Type};

pub(super) fn generate(
    md: &Metadata,
    names: &[String],
    selected: &[Interface],
    items: &[Item],
    paired: Option<crate::Paired>,
    typed: &super::typed::Methods,
) -> Result<String, String> {
    if names.is_empty() {
        return Ok(String::new());
    }
    let callback_attr: syn::Path = if paired.is_some() {
        parse_quote!(::winelib::wow64_callback)
    } else {
        parse_quote!(::winelib::native_callback)
    };
    let guest = paired.map(|w| Types::new(items, Mode::App, w));
    let mut seen = BTreeSet::new();
    let mut file: syn::File = parse_quote! { #[allow(unused_imports)] use super::*; };
    for name in names {
        if !seen.insert(name) || !selected.iter().any(|i| i.name == *name && i.sink) {
            return Err(format!("expected a unique reverse table for {name}"));
        }
        let table = items
            .iter()
            .find_map(|item| match item {
                Item::Struct(s) if s.ident == format!("{name}_Vtbl") => Some(s),
                _ => None,
            })
            .ok_or_else(|| format!("missing reverse table for {name}"))?;
        let vt = &table.ident;
        let interface = Ident::new(name, vt.span());
        let implementation = Ident::new(&format!("{name}_Impl"), vt.span());
        let mut ids = Vec::new();
        let mut current = Some(name.clone());
        while let Some(id) = current {
            ids.push(
                *md.iids
                    .get(&id)
                    .ok_or_else(|| format!("missing IID for {id}"))?,
            );
            current = base(md.table(&id)?)?;
        }
        let mut methods = Vec::<syn::TraitItemFn>::new();
        let mut fields = Vec::<syn::FieldValue>::new();
        // The normalized reverse table always has the sys IUnknown prefix.
        for slot in table.fields.iter().skip(1) {
            let method = slot.ident.as_ref().ok_or("unnamed COM member")?;
            let Type::BareFn(sig) = &slot.ty else {
                return Err("missing callback signature".into());
            };
            let callback = Ident::new(&format!("__com_{name}_{method}"), vt.span());
            let mut args = Vec::<syn::FnArg>::new();
            let mut params = Vec::new();
            for (n, arg) in sig.inputs.iter().skip(1).enumerate() {
                let arg_name = Ident::new(&format!("arg{n}"), vt.span());
                let ty = if let Some(g) = &guest {
                    g.surface(&arg.ty)?
                } else {
                    arg.ty.clone()
                };
                args.push(parse_quote!(#arg_name: #ty));
                params.push(arg_name);
            }
            let syn::ReturnType::Type(_, ret) = &sig.output else {
                return Err("missing callback result".into());
            };
            let ret = if let Some(g) = &guest {
                g.surface(ret)?
            } else {
                (**ret).clone()
            };
            let (definition, body) = if let Some(plan) = typed.get(name, method) {
                plan.callback(&implementation, method, &params)
            } else {
                (
                    parse_quote! {
                        /// # Safety
                        /// All raw arguments and outputs must obey the SDK method contract.
                        unsafe fn #method(&self, #(#args),*) -> #ret;
                    },
                    parse_quote!({unsafe { target::<dyn #implementation>(this).#method(#(#params),*) }}),
                )
            };
            methods.push(definition);
            file.items.push(parse_quote! {
                #[#callback_attr]
                unsafe fn #callback(this: *mut core::ffi::c_void, #(#args),*) -> #ret #body
            });
            fields.push(parse_quote!(#method: #callback));
        }
        file.items.push(parse_quote! {
            #[allow(non_camel_case_types, clippy::too_many_arguments)]
            pub trait #implementation: 'static { #(#methods)* }
        });
        file.items.push(parse_quote! {
            impl<T: Implement + #implementation> Register<T> for #interface {
                fn install(builder: &mut Builder<T>) -> Result<()> {
                    let target: Rc<dyn #implementation> = builder.value.clone();
                    let table = ::winelib::abi!(#vt { base__: unknown_table(), #(#fields),* });
                    builder.attach(target, table, &[#(#ids),*])
                }
            }
        });
    }
    let mut source = include_str!("../implement.rs.in")
        .replace(
            "@CALLBACK@",
            if paired.is_some() {
                "wow64_callback"
            } else {
                "native_callback"
            },
        )
        .replace(
            "@REQUIRE@",
            if paired == Some(crate::Paired::Pe32) {
                "require_wow64"
            } else {
                "require_native"
            },
        );
    source.push_str(&prettyplease::unparse(&file));
    Ok(source)
}
