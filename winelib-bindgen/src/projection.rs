//! The original WinMD signature is the source of both the Rust input and its
//! representation in memory. Never classify a value by its lowered slot.
use crate::{calls::Slot, Paired};
use std::collections::BTreeMap;
use syn::{
    parse_quote, Expr, GenericArgument, Ident, Item, PathArguments, ReturnType, Type, TypeBareFn,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    App,
    Layout,
}

pub(crate) struct Types {
    pub aliases: BTreeMap<String, Type>,
    mode: Mode,
    width: Paired,
}

enum Meaning<'a> {
    Handle(Slot),
    Callback(&'a TypeBareFn, bool),
    Other(&'a Type),
}

// Explicit SDK typedefs, not a rule about spelling, pointee type or address.
// In particular a PVOID or an arbitrary application *mut c_void is data.
pub(super) fn opaque(name: &str) -> bool {
    matches!(
        name,
        "HANDLE"
            | "HWND"
            | "HMODULE"
            | "HINSTANCE"
            | "HMENU"
            | "HICON"
            | "HCURSOR"
            | "HBRUSH"
            | "HFONT"
            | "HBITMAP"
            | "HDC"
            | "HGDIOBJ"
            | "HPEN"
            | "HGLOBAL"
            | "HLOCAL"
            | "HACCEL"
            | "HHOOK"
            | "HMONITOR"
            | "HKEY"
            | "HKL"
            | "HIMC"
            | "HIMCC"
            | "HWINSTA"
            | "HDESK"
            | "HRSRC"
            | "HPALETTE"
            | "HRGN"
            | "HRAWINPUT"
            | "HENHMETAFILE"
            | "HMETAFILE"
            | "HDROP"
            | "SC_HANDLE"
            | "SOCKET"
    )
}

impl Types {
    pub fn new(items: &[Item], mode: Mode, width: Paired) -> Self {
        let aliases = items
            .iter()
            .filter_map(|item| match item {
                Item::Type(t) => Some((t.ident.to_string(), (*t.ty).clone())),
                _ => None,
            })
            .collect();
        Self {
            aliases,
            mode,
            width,
        }
    }

    fn meaning<'a>(&'a self, mut ty: &'a Type) -> Result<Meaning<'a>, String> {
        let mut nullable = false;
        let mut handle = false;
        let mut remaining = self.aliases.len();
        loop {
            match ty {
                Type::Paren(t) => ty = &t.elem,
                Type::Path(p) if p.qself.is_none() => {
                    let last = p.path.segments.last().unwrap();
                    if last.ident == "Option" && !nullable {
                        if let PathArguments::AngleBracketed(args) = &last.arguments {
                            if args.args.len() == 1 {
                                if let GenericArgument::Type(inner) = &args.args[0] {
                                    ty = inner;
                                    nullable = true;
                                    continue;
                                }
                            }
                        }
                    }
                    if p.path.segments.iter().any(|s| !s.arguments.is_none()) {
                        return Err(format!("unsupported generic guest type: {ty:?}"));
                    }
                    let name = last.ident.to_string();
                    if let Some(alias) = self.aliases.get(&name) {
                        remaining = remaining.checked_sub(1).ok_or("cyclic WoW64 type alias")?;
                        handle |= self.width == Paired::Pe32 && opaque(&name);
                        ty = alias;
                        continue;
                    }
                    break;
                }
                Type::BareFn(f) => {
                    if f.unsafety.is_none()
                        || f.variadic.is_some()
                        || f.lifetimes.is_some()
                        || f.abi
                            .as_ref()
                            .and_then(|abi| abi.name.as_ref())
                            .is_none_or(|abi| abi.value() != "system")
                    {
                        return Err("unsupported guest callback convention".into());
                    }
                    return Ok(Meaning::Callback(f, nullable));
                }
                _ => break,
            }
        }
        if nullable {
            return Err("unsupported guest Option type".into());
        }
        if handle {
            if matches!(ty, Type::Ptr(_)) {
                return Ok(Meaning::Handle(Slot::Pointer));
            }
            if *ty == parse_quote!(usize) {
                return Ok(Meaning::Handle(Slot::Integer("uint32_t")));
            }
        }
        Ok(Meaning::Other(ty))
    }

    // Choose the wire slot only after resolving the same semantic signature
    // used for field construction, callback tokens and direct Rust parameters.
    pub fn slot(&self, ty: &Type) -> Result<Slot, String> {
        match self.meaning(ty)? {
            Meaning::Handle(slot) => Ok(slot),
            Meaning::Callback(..) | Meaning::Other(Type::Ptr(_)) => Ok(Slot::Pointer),
            Meaning::Other(Type::Path(p)) if p.path.get_ident().is_some() => {
                let name = p.path.get_ident().unwrap().to_string();
                Ok(Slot::Integer(match name.as_str() {
                    "u8" => "uint8_t",
                    "i8" => "int8_t",
                    "u16" => "uint16_t",
                    "i16" => "int16_t",
                    "u32" => "uint32_t",
                    "i32" => "int32_t",
                    "usize" => match self.width {
                        Paired::Pe32 => "uint32_t",
                        Paired::Pe64 | Paired::Pe64Aarch64 => "uint64_t",
                    },
                    "isize" => match self.width {
                        Paired::Pe32 => "int32_t",
                        Paired::Pe64 | Paired::Pe64Aarch64 => "int64_t",
                    },
                    "u64" => "uint64_t",
                    "i64" => "int64_t",
                    _ => return Err(format!("unsupported WoW64 value type {name}")),
                }))
            }
            _ => Err("unsupported WoW64 parameter or return type".into()),
        }
    }

    pub fn surface(&self, ty: &Type) -> Result<Type, String> {
        self.project(ty, false, 0)
    }

    pub fn stored(&self, ty: &Type) -> Result<Type, String> {
        self.project(ty, true, 0)
    }

    fn project(&self, ty: &Type, stored: bool, depth: usize) -> Result<Type, String> {
        if depth > 64 {
            return Err("recursive or excessively nested guest alias".into());
        }
        let app = self.mode == Mode::App;
        let original = match self.meaning(ty)? {
            Meaning::Handle(_) if app => {
                return Ok(if stored {
                    parse_quote!(::winelib::wow64::Handle32)
                } else {
                    parse_quote!(::winelib::wow64::Handle)
                })
            }
            Meaning::Callback(f, nullable) => {
                if !app {
                    return Ok(match self.width {
                        Paired::Pe32 => parse_quote!(u32),
                        Paired::Pe64 | Paired::Pe64Aarch64 => parse_quote!(u64),
                    });
                }
                let args = f
                    .inputs
                    .iter()
                    .map(|arg| self.project(&arg.ty, false, depth + 1))
                    .collect::<Result<Vec<_>, _>>()?;
                let ret = match &f.output {
                    ReturnType::Default => parse_quote!(()),
                    ReturnType::Type(_, ty) => self.project(ty, false, depth + 1)?,
                };
                let signature: Type = parse_quote!(fn(#(#args),*) -> #ret);
                return Ok(if stored {
                    match self.width {
                        Paired::Pe32 => parse_quote!(::winelib::wow64::Callback32<#signature>),
                        Paired::Pe64 | Paired::Pe64Aarch64 => {
                            parse_quote!(::winelib::wow64::Callback64<#signature>)
                        }
                    }
                } else if nullable {
                    parse_quote!(Option<::winelib::wow64::Token<#signature>>)
                } else {
                    parse_quote!(::winelib::wow64::Token<#signature>)
                });
            }
            Meaning::Other(t) if app => t,
            _ => ty,
        };
        Ok(match original {
            Type::Ptr(ptr) => {
                let elem = self.project(&ptr.elem, true, depth + 1)?;
                if ptr.mutability.is_some() {
                    if stored && self.width == Paired::Pe32 {
                        parse_quote!(Ptr32<#elem>)
                    } else {
                        parse_quote!(*mut #elem)
                    }
                } else if stored && self.width == Paired::Pe32 {
                    parse_quote!(ConstPtr32<#elem>)
                } else {
                    parse_quote!(*const #elem)
                }
            }
            Type::Array(a) if matches!(a.len, syn::Expr::Lit(_)) => {
                let elem = self.project(&a.elem, stored, depth + 1)?;
                let len = &a.len;
                parse_quote!([#elem; #len])
            }
            Type::Paren(t) => self.project(&t.elem, stored, depth + 1)?,
            Type::Path(p) if p.qself.is_none() => {
                if self.width == Paired::Pe32 && stored && p.path.is_ident("usize") {
                    parse_quote!(u32)
                } else if self.width == Paired::Pe32 && stored && p.path.is_ident("isize") {
                    parse_quote!(i32)
                } else {
                    original.clone()
                }
            }
            _ => return Err(format!("unsupported guest type: {original:?}")),
        })
    }

    // Only a single crossing. Record elements have already been constructed in
    // their target layout; we never walk through pointers or marshal a record.
    fn convert(&self, ty: &Type, expr: Expr, site: &str) -> Result<Expr, String> {
        let stored = self.stored(ty)?;
        if stored == self.surface(ty)? {
            return Ok(expr);
        }
        if let Meaning::Other(Type::Array(a)) = self.meaning(ty)? {
            let value = self.convert(&a.elem, parse_quote!(item), site)?;
            return Ok(parse_quote!((#expr).map(|item| #value)));
        }
        Ok(parse_quote!(::winelib::abi_at::<#stored, _>(#expr, #site)))
    }

    pub fn pack(&self, ty: &Type, arg: &Ident, site: &str) -> Result<Expr, String> {
        let slot = self.slot(ty)?;
        let expr = self.convert(ty, parse_quote!(#arg), site)?;
        let meaning = self.meaning(ty)?;
        if matches!(meaning, Meaning::Handle(_)) {
            return Ok(parse_quote!(u64::from((#expr).0)));
        }
        Ok(match (self.width, slot) {
            (Paired::Pe32, Slot::Pointer) => parse_quote!(u64::from((#expr).addr())),
            (Paired::Pe64 | Paired::Pe64Aarch64, Slot::Pointer) => {
                if matches!(meaning, Meaning::Callback(..)) {
                    parse_quote!((#expr).addr())
                } else {
                    parse_quote!((#expr).addr() as u64)
                }
            }
            (_, Slot::Integer("uint64_t"))
                if matches!(meaning, Meaning::Other(t) if *t == parse_quote!(u64)) =>
            {
                expr
            }
            (_, Slot::Integer(_)) => parse_quote!((#expr) as u64),
        })
    }

    // PE32/PE64 code pointers returned by Windows are not host tokens. Keep them
    // typed but non-callable; unlike incoming callbacks they need no identity.
    pub fn result(&self, ty: &Type, value: Expr, site: &str) -> Result<(Type, Expr), String> {
        let output = self.surface(ty)?;
        if self.width.is_64() {
            let expr = match self.meaning(ty)? {
                Meaning::Handle(_) => unreachable!("PE64 does not project handles"),
                Meaning::Callback(..) => {
                    return Ok((
                        self.stored(ty)?,
                        parse_quote!(::winelib::wow64::Callback64::from_addr(#value)),
                    ))
                }
                Meaning::Other(Type::Ptr(p)) if p.mutability.is_some() => {
                    parse_quote!(::core::ptr::with_exposed_provenance_mut((#value) as usize))
                }
                Meaning::Other(Type::Ptr(_)) => {
                    parse_quote!(::core::ptr::with_exposed_provenance((#value) as usize))
                }
                Meaning::Other(t) if *t == parse_quote!(isize) => {
                    parse_quote!((#value) as isize)
                }
                Meaning::Other(t) if *t == parse_quote!(usize) => {
                    parse_quote!((#value) as usize)
                }
                Meaning::Other(t) if *t == parse_quote!(u64) => value,
                _ => parse_quote!((#value) as #output),
            };
            return Ok((output, expr));
        }
        let checked: Expr = parse_quote!(<u32 as ::core::convert::TryFrom<u64>>::try_from(#value)
            .unwrap_or_else(|_| ::winelib::fatal(format_args!("{}: invalid PE32 address {:#x}", #site, #value))));
        let expr = match self.meaning(ty)? {
            Meaning::Handle(_) => parse_quote!(::winelib::wow64::Handle((#checked) as usize)),
            Meaning::Callback(..) => {
                return Ok((
                    self.stored(ty)?,
                    parse_quote!(::winelib::wow64::Callback32::from_addr(#checked)),
                ))
            }
            // A direct result is not a stored host-constructed pointer slot.
            // Preserve its bits; the caller may preflight the range before use.
            Meaning::Other(Type::Ptr(p)) if p.mutability.is_some() => {
                parse_quote!(::core::ptr::with_exposed_provenance_mut((#checked) as usize))
            }
            Meaning::Other(Type::Ptr(_)) => {
                parse_quote!(::core::ptr::with_exposed_provenance((#checked) as usize))
            }
            Meaning::Other(t) if *t == parse_quote!(isize) => {
                parse_quote!((#value) as i32 as isize)
            }
            Meaning::Other(t) if *t == parse_quote!(usize) => {
                parse_quote!((#value) as u32 as usize)
            }
            Meaning::Other(t) if *t == parse_quote!(u64) => value,
            _ => parse_quote!((#value) as #output),
        };
        Ok((output, expr))
    }
}

/// Emit helpers before inserting any synthetic alignment fields. Native
/// signatures are identity functions so Rust performs ordinary coercions.
pub(crate) fn helpers(items: &mut Vec<Item>, guest: Option<&Types>) -> Result<(), String> {
    let mut generated = Vec::new();
    for item in items.iter() {
        let (name, fields) = match item {
            Item::Struct(s) => (&s.ident, &s.fields),
            Item::Union(u) => (&u.ident, &syn::Fields::Named(u.fields.clone())),
            Item::Impl(i) => {
                if i.items.iter().any(|member| matches!(member, syn::ImplItem::Fn(f) if f.sig.ident.to_string().starts_with("__winelib_abi_"))) {
                    return Err("reserved __winelib_abi_ method".into());
                }
                continue;
            }
            _ => continue,
        };
        let mut helpers = Vec::<syn::ImplItemFn>::new();
        for field in fields {
            let Some(id) = &field.ident else { continue };
            let suffix = id.to_string();
            let suffix = suffix.trim_start_matches("r#");
            if suffix.starts_with("__winelib_abi_") || suffix.starts_with("__winelib_align_") {
                return Err(format!("reserved ABI field {name}.{id}"));
            }
            let helper = Ident::new(&format!("__winelib_abi_{suffix}"), id.span());
            let ty = &field.ty;
            let (input, output, value) = if let Some(g) = guest {
                (
                    g.surface(ty)?,
                    g.stored(ty)?,
                    g.convert(ty, parse_quote!(value), &format!("{name}.{id}"))?,
                )
            } else {
                (ty.clone(), ty.clone(), parse_quote!(value))
            };
            let attrs = field.attrs.iter().filter(|a| a.path().is_ident("cfg"));
            helpers.push(parse_quote! {
                #(#attrs)* #[doc(hidden)] #[inline]
                pub fn #helper(value: #input) -> #output { #value }
            });
        }
        if !helpers.is_empty() {
            generated.push(parse_quote! {
                #[allow(non_snake_case, clippy::type_complexity)]
                impl #name { #(#helpers)* }
            });
        }
    }
    items.extend(generated);
    Ok(())
}
