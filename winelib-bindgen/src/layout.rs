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

// Compute Windows facts from the selected declarations, not the Rust host or
// the rewritten fields. Explicit packing caps member alignment, not stride.
#[derive(Clone, Copy)]
struct Shape {
    size: usize,
    align: usize,
}

impl Shape {
    fn scalar(size: usize) -> Self {
        Self { size, align: size }
    }
}

struct Windows<'a> {
    target: crate::Target,
    aliases: BTreeMap<Ident, &'a Type>,
    records: BTreeMap<Ident, Shape>,
}

impl Windows<'_> {
    fn shape(&self, ty: &Type, depth: usize) -> Result<Option<Shape>, String> {
        if depth > 128 {
            return Err("cyclic or excessively nested ABI declaration".into());
        }
        let pointer = Shape::scalar(if self.target == crate::Target::I386 {
            4
        } else {
            8
        });
        let shape = match ty {
            Type::Ptr(_) | Type::BareFn(_) => pointer,
            Type::Paren(t) => return self.shape(&t.elem, depth + 1),
            Type::Array(a) => {
                let Some(elem) = self.shape(&a.elem, depth + 1)? else {
                    return Ok(None);
                };
                let syn::Expr::Lit(lit) = &a.len else {
                    return Err("expected literal ABI array dimension".into());
                };
                let syn::Lit::Int(count) = &lit.lit else {
                    return Err("expected integer ABI array dimension".into());
                };
                let count = count.base10_parse().map_err(|e| e.to_string())?;
                Shape {
                    size: elem.size.checked_mul(count).ok_or("ABI array overflow")?,
                    ..elem
                }
            }
            Type::Path(p) => {
                let id = &p.path.segments.last().unwrap().ident;
                if let Some(alias) = self.aliases.get(id) {
                    return self.shape(alias, depth + 1);
                }
                match id.to_string().as_str() {
                    "bool" | "u8" | "i8" => Shape::scalar(1),
                    "u16" | "i16" => Shape::scalar(2),
                    "u32" | "i32" | "f32" => Shape::scalar(4),
                    "u64" | "i64" | "f64" => Shape::scalar(8),
                    "usize" | "isize" | "Option" => pointer,
                    _ => return Ok(self.records.get(id).copied()),
                }
            }
            _ => return Err(format!("unsupported Windows layout: {ty:?}")),
        };
        Ok(Some(shape))
    }
}

fn representation(attrs: &[syn::Attribute]) -> Result<(usize, usize), String> {
    let (mut pack, mut align) = (usize::MAX, 1);
    for repr in attrs.iter().filter(|a| a.path().is_ident("repr")) {
        repr.parse_nested_meta(|m| {
            if m.path.is_ident("packed") || m.path.is_ident("align") {
                let mut n = 1;
                if m.input.peek(syn::token::Paren) {
                    let args;
                    syn::parenthesized!(args in m.input);
                    n = args.parse::<syn::LitInt>()?.base10_parse::<usize>()?;
                }
                if !n.is_power_of_two() {
                    return Err(m.error("invalid ABI alignment"));
                }
                if m.path.is_ident("packed") {
                    pack = n;
                } else {
                    align = align.max(n);
                }
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    }
    Ok((pack, align))
}

/// Emit assertions against the selected target before adding any marker fields
/// or rewriting pointers. Paired dynamic exports deal only in scalars and void
/// pointers. Only system headers also have named SDK records to check in C.
pub(crate) fn checks(
    items: &[Item],
    target: crate::Target,
    guest: Option<&crate::projection::Types>,
) -> Result<(Vec<Item>, String), String> {
    checks_with_sdk(items, target, guest, &BTreeSet::new())
}

// A by-value SDK member can change its internal field offsets without
// changing its parent's size. Follow aliases and arrays, never pointees or
// callback signatures. Anonymous WinMD types have no standalone C name.
fn embedded(ty: &Type) -> Option<String> {
    match ty {
        Type::Array(a) => embedded(&a.elem),
        Type::Paren(p) => embedded(&p.elem),
        Type::Path(p) => Some(p.path.get_ident()?.to_string()),
        _ => None,
    }
}

fn sdk_closure(items: &[Item], roots: &BTreeSet<String>) -> BTreeSet<String> {
    let mut records = roots.clone();
    if records.is_empty() {
        return records;
    }
    // At this point guest lowering has already selected the x86 cfg fields.
    loop {
        let before = records.len();
        for item in items {
            let (name, fields) = match item {
                Item::Type(t) => {
                    if records.contains(&t.ident.to_string()) {
                        records.extend(embedded(&t.ty));
                    }
                    continue;
                }
                Item::Struct(s) => {
                    let Fields::Named(fields) = &s.fields else {
                        continue;
                    };
                    (&s.ident, fields)
                }
                Item::Union(u) => (&u.ident, &u.fields),
                _ => continue,
            };
            if records.contains(&name.to_string()) {
                records.extend(
                    fields
                        .named
                        .iter()
                        .filter(|f| f.ident.as_ref().is_none_or(|id| id != "Anonymous"))
                        .filter_map(|f| embedded(&f.ty)),
                );
            }
        }
        if records.len() == before {
            return records;
        }
    }
}

pub(super) fn checks_with_sdk(
    items: &[Item],
    target: crate::Target,
    guest: Option<&crate::projection::Types>,
    sdk_records: &BTreeSet<String>,
) -> Result<(Vec<Item>, String), String> {
    use std::fmt::Write;
    let sdk_records = sdk_closure(items, sdk_records);
    let mut model = Windows {
        target,
        aliases: BTreeMap::new(),
        records: BTreeMap::new(),
    };
    let mut pending = Vec::new();
    for item in items {
        match item {
            Item::Type(t) => {
                model.aliases.insert(t.ident.clone(), &*t.ty);
            }
            Item::Struct(s) => pending.push((
                &s.ident,
                &s.attrs,
                false,
                s.fields.iter().collect::<Vec<_>>(),
            )),
            Item::Union(u) => {
                pending.push((&u.ident, &u.attrs, true, u.fields.named.iter().collect()))
            }
            _ => (),
        }
    }
    let mut rust = Vec::new();
    let mut c = String::new();
    while !pending.is_empty() {
        let before = pending.len();
        'record: for (name, attrs, union, fields) in std::mem::take(&mut pending) {
            let (pack, mut align) = representation(attrs)?;
            let mut size = 0usize;
            let mut offsets = Vec::new();
            for field in &fields {
                if !target.enabled(&field.attrs)? {
                    continue;
                }
                let Some(shape) = model.shape(&field.ty, 0)? else {
                    pending.push((name, attrs, union, fields));
                    continue 'record;
                };
                let member = pack.min(shape.align);
                align = align.max(member);
                let offset = if union {
                    0
                } else {
                    size.checked_next_multiple_of(member)
                        .ok_or("ABI offset overflow")?
                };
                size = size.max(offset.checked_add(shape.size).ok_or("ABI size overflow")?);
                offsets.push((field, offset, shape));
            }
            size = size
                .checked_next_multiple_of(align)
                .ok_or("ABI padding overflow")?;
            model.records.insert(name.clone(), Shape { size, align });
            let builtin = guest.is_some()
                && matches!(
                    name.to_string().as_str(),
                    "WNDCLASSEXW"
                        | "WNDCLASSEXA"
                        | "WNDCLASSW"
                        | "WNDCLASSA"
                        | "MSG"
                        | "POINT"
                        | "RECT"
                        | "SYSTEMTIME"
                        | "FILETIME"
                        | "OVERLAPPED"
                        | "SYSTEM_INFO"
                        | "UNICODE_STRING"
                        | "STARTUPINFOW"
                        | "STARTUPINFOA"
                        | "PROCESS_INFORMATION"
                        | "SECURITY_ATTRIBUTES"
                        | "WSADATA"
                );
            let sdk = builtin || sdk_records.contains(&name.to_string());
            // WinMD uses the tag for VARIANT and Rust-style casing for GUID.
            let c_name = if name == "tagVARIANT" {
                "VARIANT".into()
            } else {
                name.to_string()
            };
            if sdk {
                if name == "UNICODE_STRING" {
                    c.push_str("#include <winternl.h>\n");
                }
                writeln!(c, "_Static_assert(sizeof({c_name}) == {size} && _Alignof({c_name}) == {align}, \"{name} layout\");").unwrap();
            }
            let mut assertions = Vec::<syn::Stmt>::new();
            let mut types = Vec::<syn::Stmt>::new();
            for (field, offset, shape) in offsets {
                let Some(id) = &field.ident else { continue };
                let size = shape.size;
                let ty = if let Some(g) = guest {
                    g.stored(&field.ty)?
                } else {
                    field.ty.clone()
                };
                assertions
                    .push(parse_quote!(assert!(::core::mem::offset_of!(#name, #id) == #offset);));
                assertions.push(parse_quote!(assert!(::core::mem::size_of::<#ty>() == #size);));
                // Size and offset alone can miss a smaller field followed by
                // padding. Check the actual field without taking a reference
                // (packed fields can be unaligned), even for union members.
                types.push(parse_quote!(let _: *const #ty = ::core::ptr::addr_of!((*record).#id);));
                if sdk && id != "Anonymous" {
                    let mut id = syn::ext::IdentExt::unraw(id).to_string();
                    if name == "GUID" {
                        id[..1].make_ascii_uppercase();
                    }
                    writeln!(c,"_Static_assert(offsetof({c_name}, {id}) == {offset} && sizeof((({c_name} *)0)->{id}) == {size}, \"{name}.{id}\");").unwrap();
                }
            }
            if !types.is_empty() {
                rust.push(parse_quote! {
                    const _: fn(*const #name) = |record| unsafe { #(#types)* };
                });
            }
            rust.push(parse_quote! {
                const _: () = {
                    assert!(::core::mem::size_of::<#name>() == #size);
                    assert!(::core::mem::align_of::<#name>() == #align);
                    #(#assertions)*
                };
            });
        }
        if pending.len() == before {
            return Err(format!(
                "unresolved or cyclic ABI layout for {}",
                pending[0].0
            ));
        }
    }
    Ok((rust, c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdk_members_follow_aliases_arrays_and_unions_but_not_pointers() {
        let input: syn::File = parse_quote! {
            struct Leaf { value: u32 }
            union Nested { leaf: Leaf, bits: u32 }
            type Alias = [Nested; 2];
            struct Remote { other: u32 }
            struct Root { items: Alias, ptr: *const Remote }
        };
        let roots = BTreeSet::from(["Root".to_owned()]);
        let (_, c) = checks_with_sdk(&input.items, crate::Target::I386, None, &roots).unwrap();
        assert!(c.contains("offsetof(Leaf, value)"));
        assert!(c.contains("offsetof(Nested, leaf)"));
        assert!(!c.contains("Remote"));
    }
}
