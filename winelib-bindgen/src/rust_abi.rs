//! A deliberately small, target-independent subset of Rust, not a Rust resolver.
mod metadata;
mod projection;
mod wow64;
use crate::{guest, layout, render, valid_name, Abi, Target};
use std::collections::{BTreeMap, BTreeSet};
use syn::{
    parse_quote, visit_mut::VisitMut, Attribute, Expr, GenericArgument, Ident, Item, PathArguments,
    ReturnType, Type, TypeBareFn, UseTree, Visibility,
};

pub(super) struct Metadata {
    pub bytes: Vec<u8>,
    // Keep Rust-only derives out of WinMD. Never propagate automatic zeroed
    // constructors from sys: a required callback must not be initialized to null.
    derives: BTreeMap<String, Vec<Attribute>>,
}

pub(super) struct Contract {
    types: syn::File,
    exports: BTreeMap<String, Ident>,
}

fn public(vis: &Visibility, attrs: &[Attribute]) -> Result<(), String> {
    if !matches!(vis, Visibility::Public(_)) || attrs.iter().any(|a| !a.path().is_ident("doc")) {
        return Err("expected an unconditional public ABI declaration".into());
    }
    Ok(())
}

fn exports(module: syn::ItemMod) -> Result<BTreeMap<String, Ident>, String> {
    public(&module.vis, &module.attrs)?;
    let mut exports = BTreeMap::new();
    let expected = "expected `pub use super::FunctionType as export_name;` in exports";
    for item in module.content.ok_or("expected inline exports module")?.1 {
        let Item::Use(u) = item else {
            return Err(expected.into());
        };
        public(&u.vis, &u.attrs)?;
        let UseTree::Path(path) = u.tree else {
            return Err(expected.into());
        };
        if u.leading_colon.is_some() || path.ident != "super" {
            return Err(expected.into());
        }
        let (name, ty) = match *path.tree {
            UseTree::Rename(r) => (r.rename.to_string(), r.ident),
            UseTree::Name(n) => (n.ident.to_string(), n.ident),
            _ => return Err(expected.into()),
        };
        if !valid_name(&name) || exports.insert(name.clone(), ty).is_some() {
            return Err(format!("invalid or duplicate export {name}"));
        }
    }
    Ok(exports)
}

fn option_inner(ty: &Type) -> Option<&Type> {
    let Type::Path(p) = ty else { return None };
    if p.qself.is_some() || p.path.segments.len() != 1 || p.path.segments[0].ident != "Option" {
        return None;
    }
    let PathArguments::AngleBracketed(args) = &p.path.segments[0].arguments else {
        return None;
    };
    if args.args.len() != 1 {
        return None;
    }
    let GenericArgument::Type(inner) = args.args.first()? else {
        return None;
    };
    Some(inner)
}

impl Metadata {
    pub(super) fn parse(source: &str) -> Result<Self, String> {
        let mut types = syn::parse_file(source).map_err(|e| e.to_string())?;
        if !types.attrs.is_empty() || types.shebang.is_some() {
            return Err("put crate attributes outside the shared declarations".into());
        }
        let mut symbols = None;
        let mut names = BTreeSet::new();
        let mut alignments = BTreeMap::new();
        let mut derives = BTreeMap::new();
        for item in std::mem::take(&mut types.items) {
            let name = match &item {
                Item::Mod(m) if m.ident == "exports" && symbols.is_none() => {
                    symbols = Some(exports(m.clone())?);
                    continue;
                }
                Item::Type(t) if t.generics == syn::Generics::default() => {
                    public(&t.vis, &t.attrs)?;
                    t.ident.to_string()
                }
                Item::Struct(_) | Item::Union(_) => {
                    let (ident, attrs, vis, empty) = match &item {
                        Item::Struct(s)
                            if s.generics == syn::Generics::default()
                                && matches!(s.fields, syn::Fields::Named(_)) =>
                        {
                            (&s.ident, &s.attrs, &s.vis, s.fields.is_empty())
                        }
                        Item::Union(u) if u.generics == syn::Generics::default() => {
                            (&u.ident, &u.attrs, &u.vis, u.fields.named.is_empty())
                        }
                        _ => return Err("expected an ABI record with named fields".into()),
                    };
                    let mut repr_c = false;
                    for attr in attrs {
                        if attr.path().is_ident("repr") {
                            attr.parse_nested_meta(|m| {
                                if m.path.is_ident("C") {
                                    repr_c = true;
                                } else if m.path.is_ident("align") {
                                    let content;
                                    syn::parenthesized!(content in m.input);
                                    let n =
                                        content.parse::<syn::LitInt>()?.base10_parse::<i32>()?;
                                    if !(1..=1 << 29).contains(&n)
                                        || !(n as u32).is_power_of_two()
                                        || !content.is_empty()
                                    {
                                        return Err(m.error("invalid ABI alignment"));
                                    }
                                    alignments
                                        .entry(ident.to_string())
                                        .and_modify(|v: &mut i32| *v = (*v).max(n))
                                        .or_insert(n);
                                } else {
                                    return Err(m.error("expected C or align"));
                                }
                                Ok(())
                            })
                            .map_err(|e| e.to_string())?;
                        } else if !attr.path().is_ident("doc") && !attr.path().is_ident("derive") {
                            return Err("unsupported ABI record attribute".into());
                        }
                    }
                    if !repr_c || !matches!(vis, Visibility::Public(_)) {
                        return Err(format!("{} requires public #[repr(C)]", ident));
                    }
                    // WinMD projects an empty record as a byte, shifting enclosing fields.
                    if empty {
                        return Err(format!("{} requires at least one field", ident));
                    }
                    derives.insert(
                        ident.to_string(),
                        attrs
                            .iter()
                            .filter(|a| !a.path().is_ident("repr"))
                            .cloned()
                            .collect(),
                    );
                    ident.to_string()
                }
                _ => {
                    return Err(
                        "expected ABI records, type aliases or a single exports module".into(),
                    )
                }
            };
            if metadata::primitive(&name).is_some()
                || name.starts_with(metadata::NULLABLE)
                || !valid_name(&name)
                || matches!(
                    name.as_str(),
                    "Option" | "Ptr32" | "ConstPtr32" | "winelib_error" | "core" | "mem"
                )
                || !names.insert(name.clone())
            {
                return Err(format!("reserved or duplicate ABI type {name}"));
            }
            types.items.push(item);
        }
        let bytes = metadata::encode(&types, &names, &symbols.unwrap_or_default(), &alignments)?;
        Ok(Self { bytes, derives })
    }
}

impl Contract {
    pub(super) fn guest(self, mode: guest::Mode, width: crate::Paired) -> Result<String, String> {
        let guest = guest::lower_paired(
            &prettyplease::unparse(&self.types),
            mode,
            &BTreeSet::new(),
            width,
        )?;
        Ok(guest.code)
    }

    // An implementation detail must not reserve a symbol in the DLL contract.
    fn load_helper(&self) -> String {
        let mut name = String::from("__load");
        while self.exports.contains_key(&name) {
            name.push('_');
        }
        name
    }

    fn api_name(&self, name: &str) -> Result<Ident, String> {
        let api = ident(name)?;
        if !valid_name(name)
            || matches!(name, "winelib_error" | "mem" | "Ptr32" | "ConstPtr32")
            || self.types.items.iter().any(|i| match i {
                Item::Type(t) => t.ident == api,
                Item::Struct(s) => s.ident == api,
                Item::Union(u) => u.ident == api,
                _ => false,
            })
        {
            return Err(format!("invalid or duplicate API name {name}"));
        }
        if self.exports.is_empty() {
            return Err("expected at least one ABI export".into());
        }
        Ok(api)
    }

    pub(super) fn native(
        mut self,
        target: Target,
        name: &str,
        optional: &BTreeSet<String>,
        app: bool,
    ) -> Result<String, String> {
        let api = self.api_name(name)?;
        let load_helper = ident(&self.load_helper())?;
        let mut abi = Abi {
            target,
            ..Default::default()
        };
        abi.visit_file_mut(&mut self.types);
        if !abi.errors.is_empty() {
            return Err(abi.errors.join("; "));
        }
        let (checks, _) = layout::checks(&self.types.items, target, None)?;
        if app {
            crate::projection::helpers(&mut self.types.items, None)?;
        }
        if target == Target::I386 {
            layout::align_i386(&mut self.types.items)?;
        }
        self.types.items.extend(checks);
        let mut fields = Vec::<syn::Field>::new();
        let mut init = Vec::<syn::FieldValue>::new();
        let mut methods = Vec::<syn::ImplItemFn>::new();
        for (symbol, alias) in &self.exports {
            let fun = self
                .types
                .items
                .iter()
                .find_map(|item| match item {
                    Item::Type(t) if t.ident == *alias => match &*t.ty {
                        Type::BareFn(f) => Some(f),
                        _ => None,
                    },
                    _ => None,
                })
                .ok_or_else(|| format!("{symbol}: missing WinMD delegate {alias}"))?;
            let id = ident(symbol)?;
            let is_optional = optional.contains(symbol);
            let probe = ident(&format!("has_{symbol}"))?;
            if matches!(symbol.as_str(), "load" | "load_resident")
                || symbol == "__module"
                || (is_optional && self.exports.contains_key(&probe.to_string()))
            {
                return Err(format!("export {symbol} conflicts with a generated method"));
            }
            let c_name: syn::LitCStr =
                syn::parse_str(&format!("c\"{symbol}\"")).map_err(|e| e.to_string())?;
            let lookup: Expr = parse_quote! { module.lookup(#symbol, #c_name) };
            if is_optional {
                fields.push(parse_quote!(#id: Option<#alias>));
                init.push(parse_quote!(#id: match #lookup {
                    Ok(ptr) => Some(unsafe { ::core::mem::transmute::<*const (), #alias>(ptr) }),
                    Err(winelib_error::Error::MissingExport { code: winelib_error::Win32Error(127), .. }) => None,
                    Err(e) => return Err(e),
                }));
                methods.push(parse_quote! {
                    /// Whether this optional export was resolved when the DLL was loaded.
                    pub fn #probe(&self) -> ::core::primitive::bool { self.#id.is_some() }
                });
            } else {
                fields.push(parse_quote!(#id: #alias));
                init.push(parse_quote!(#id: unsafe { ::core::mem::transmute::<*const (), #alias>(#lookup?) }));
            }
            methods.push(method(&id, fun, is_optional, app)?);
        }
        self.types.items.push(parse_quote! {
            #[allow(non_snake_case)]
            mod __winelib_api {
                use super::*;
                /// A loaded native DLL and its resolved exports.
                ///
                /// Drop the owner on a Wine thread after all uses end. Use
                /// [`Self::load_resident`] if the DLL must stay loaded.
                pub struct #api {
                    __module: __winelib_loader::Module,
                    #(#fields,)*
                }
                impl #api {
                    /// Load the DLL and resolve all selected exports on the Wine thread.
                    ///
                    /// # Errors
                    ///
                    /// Rejects empty, oversized or NUL-containing paths. Allocation,
                    /// loading and required symbol lookup can fail. Only an optional
                    /// export missing with `ERROR_PROC_NOT_FOUND` is treated as absent.
                    ///
                    /// # Safety
                    /// Use a trusted DLL and search path. Exports must match the declared
                    /// Windows ABI. All outstanding work, callbacks and references into the
                    /// module must end before dropping this object. Final detach must be safe
                    /// on any participating Wine thread.
                    pub unsafe fn load(path: &str) -> winelib_error::Result<Self> {
                        unsafe { Self::#load_helper(path, false) }
                    }
                    /// Retain the module reference from LoadLibraryW until process exit,
                    /// even if export lookup fails. Drop releases only the binding.
                    /// # Safety
                    /// Use a trusted path and matching ABI as for `load`. Residency
                    /// does not extend the lifetime of Rust data or callbacks.
                    pub unsafe fn load_resident(path: &str) -> winelib_error::Result<Self> {
                        unsafe { Self::#load_helper(path, true) }
                    }
                    unsafe fn #load_helper(path: &str, resident: ::core::primitive::bool) -> winelib_error::Result<Self> {
                        let module = unsafe { __winelib_loader::Module::open(path, resident)? };
                        Ok(Self { #(#init,)* __module: module })
                    }
                    #(#methods)*
                }
            }
        });
        self.types
            .items
            .push(parse_quote!(pub use self::__winelib_api::#api;));
        Ok(render(self.types, target))
    }
}

fn ident(name: &str) -> Result<Ident, String> {
    syn::parse_str(name).map_err(|_| format!("expected Rust identifier, got {name:?}"))
}

fn method(
    name: &Ident,
    fun: &TypeBareFn,
    optional: bool,
    app: bool,
) -> Result<syn::ImplItemFn, String> {
    let args = (0..fun.inputs.len())
        .map(|i| ident(&format!("arg{i}")))
        .collect::<Result<Vec<_>, _>>()?;
    let types = fun.inputs.iter().map(|a| &a.ty);
    let mut result = fun.output.clone();
    let body: Expr = if optional {
        let ret: Type = match result {
            ReturnType::Default => parse_quote!(()),
            ReturnType::Type(_, t) => *t,
        };
        result = parse_quote!(-> Option<#ret>);
        parse_quote!(self.#name.map(|f| unsafe { f(#(#args),*) }))
    } else {
        parse_quote!(unsafe { (self.#name)(#(#args),*) })
    };
    let require: Option<syn::Stmt> =
        app.then(|| parse_quote!(::winelib::thread::require_native();));
    let doc = export_doc(optional);
    Ok(parse_quote! {
        #[doc = #doc]
        ///
        /// # Safety
        /// Call on a Wine thread. Uphold the DLL contract including concurrency,
        /// affinity, buffer validity and callback lifetimes.
        pub unsafe fn #name(&self, #(#args: #types),*) #result { #require #body }
    })
}

fn export_doc(optional: bool) -> &'static str {
    if optional {
        "Call the optional DLL export. `None` means the symbol was absent, not that the call failed."
    } else {
        "Call the required DLL export and return its result without interpreting it."
    }
}

pub(super) fn with_loader(code: String, imports: String, app: bool) -> String {
    let loader = include_str!("loader.rs.in")
        .replace(
            "@REQUIRE@",
            if app {
                "::winelib::thread::require_native();"
            } else {
                ""
            },
        )
        .replace(
            "@SAVE@",
            if app {
                "let _saved = SavedError(unsafe { GetLastError() });"
            } else {
                ""
            },
        )
        .replace(
            "@DROP@",
            if app {
                r#"
            if !::winelib::thread::active_native() { return; }
            let _saved = SavedError(unsafe { GetLastError() });
            unsafe { FreeLibrary(self.handle) };"#
            } else {
                "unsafe { FreeLibrary(self.handle) };"
            },
        )
        .replace(
            "@SHARED@",
            if app {
                r#"
// SAFETY: an HMODULE is a process-wide, immutable loader reference, not
// a borrow of a thread, stack, or DLL memory. Rust ownership pins the
// module through each shared call. Invocation is unsafe and scope-checked;
// the loader contract requires safe final detach on any Wine thread.
unsafe impl Send for Module {}
unsafe impl Sync for Module {}

// Only implicit loader work restores the incoming value. A business call's
// last error belongs to the target, even on a zero or null return.
struct SavedError(u32);
impl Drop for SavedError {
    fn drop(&mut self) { unsafe { SetLastError(self.0) } }
}"#
            } else {
                ""
            },
        );
    format!(
        "{code}\nmod __winelib_loader {{
    #[allow(non_snake_case, non_camel_case_types, clippy::upper_case_acronyms)]
    mod imports {{
{imports}
    }}
    use self::imports::*;
{loader}
}}\n"
    )
}
