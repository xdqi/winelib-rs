//! Win32 aligns 64-bit scalars to eight bytes; Linux i686 only requires four.
use std::collections::{BTreeMap, BTreeSet};
use syn::{
    parse_quote,
    visit_mut::{self, VisitMut},
    ExprStruct, Fields, FieldsNamed, Ident, Item, ItemImpl, Type,
};

// Follow by-value aliases and arrays, never pointees. Nested records get their
// alignment from their own fields, including when a parent caps it with pack.
fn wide(ty: &Type, aliases: &BTreeSet<String>) -> bool {
    match ty {
        Type::Array(array) => wide(&array.elem, aliases),
        Type::Paren(paren) => wide(&paren.elem, aliases),
        Type::Path(path) => path
            .path
            .get_ident()
            .is_some_and(|id| aliases.contains(&id.to_string())),
        _ => false,
    }
}

fn mark(
    fields: &mut FieldsNamed,
    union: bool,
    aliases: &BTreeSet<String>,
) -> Result<Vec<Ident>, String> {
    let names: BTreeSet<_> = fields
        .named
        .iter()
        .filter_map(|f| f.ident.clone())
        .collect();
    let mut added = Vec::new();
    let mut aligned = false;
    for (i, field) in std::mem::take(&mut fields.named).into_iter().enumerate() {
        if !crate::Target::I386.enabled(&field.attrs)? {
            continue;
        }
        let needs_eight = wide(&field.ty, aliases);
        if needs_eight && !aligned {
            let mut name = format!("__winelib_align_{i}");
            let ident = loop {
                let id = Ident::new(&name, fields.brace_token.span.open());
                if !names.contains(&id) {
                    break id;
                }
                name.push('_');
            };
            fields.named.push(parse_quote! {
                #[doc(hidden)]
                pub #ident: [__WinelibAlign8; 0]
            });
            added.push(ident);
        }
        // All union members start at zero. Consecutive wide fields in a
        // struct have sizes divisible by eight, so one marker suffices.
        aligned = needs_eight || (union && !added.is_empty());
        fields.named.push(field);
    }
    Ok(added)
}

// Keep generated constants and constructors (e.g. Pointer64::from_address)
// complete. Unions initialize just one member and must not be rewritten.
#[derive(Default)]
struct Initializers {
    fields: BTreeMap<Ident, Vec<Ident>>,
    owner: Option<Ident>,
}

impl VisitMut for Initializers {
    fn visit_item_impl_mut(&mut self, item: &mut ItemImpl) {
        let previous = self.owner.take();
        if let Type::Path(ty) = &*item.self_ty {
            self.owner = ty.path.segments.last().map(|s| s.ident.clone());
        }
        visit_mut::visit_item_impl_mut(self, item);
        self.owner = previous;
    }

    fn visit_expr_struct_mut(&mut self, expr: &mut ExprStruct) {
        visit_mut::visit_expr_struct_mut(self, expr);
        if expr.rest.is_some() {
            return;
        }
        let ty = if expr.path.is_ident("Self") {
            self.owner.as_ref()
        } else {
            expr.path.get_ident()
        };
        if let Some(markers) = ty.and_then(|id| self.fields.get(id)) {
            for marker in markers {
                expr.fields.push(parse_quote!(#marker: []));
            }
        }
    }
}

pub(super) fn align_i386(items: &mut Vec<Item>) -> Result<(), String> {
    let mut aliases = BTreeSet::from(["u64".into(), "i64".into(), "f64".into()]);
    // WinMD declarations are not ordered by dependency.
    loop {
        let before = aliases.len();
        for item in items.iter() {
            if let Item::Type(alias) = item {
                if wide(&alias.ty, &aliases) {
                    aliases.insert(alias.ident.to_string());
                }
            }
        }
        if aliases.len() == before {
            break;
        }
    }

    let mut init = Initializers::default();
    let mut marked_union = false;
    for item in items.iter_mut() {
        match item {
            Item::Struct(record) => {
                if let Fields::Named(fields) = &mut record.fields {
                    let added = mark(fields, false, &aliases)?;
                    if !added.is_empty() {
                        init.fields.insert(record.ident.clone(), added);
                    }
                }
            }
            Item::Union(record) => {
                marked_union |= !mark(&mut record.fields, true, &aliases)?.is_empty()
            }
            _ => {}
        }
    }
    if !init.fields.is_empty() {
        for item in items.iter_mut() {
            init.visit_item_mut(item);
        }
    }
    if marked_union || !init.fields.is_empty() {
        // An explicit repr(align) would make even an indirectly packed parent
        // illegal (E0588). Cap u128's natural alignment instead. No u128 value
        // is stored, and the surrounding record's own packing still applies.
        items.push(parse_quote! {
            #[doc(hidden)]
            #[repr(C, packed(8))]
            #[derive(
                ::core::clone::Clone, ::core::marker::Copy, ::core::fmt::Debug,
                ::core::cmp::PartialEq, ::core::cmp::Eq, ::core::cmp::PartialOrd,
                ::core::cmp::Ord, ::core::hash::Hash
            )]
            pub struct __WinelibAlign8(u128);
        });
        items.push(parse_quote! {
            const _: [(); 8] = [(); core::mem::align_of::<[__WinelibAlign8; 0]>()];
        });
    }
    Ok(())
}
