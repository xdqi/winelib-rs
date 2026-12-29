//! Lower the same selected WinMD signatures to both halves of a WoW64 call.
use crate::{export_name, guest, valid_name, Import, Target};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use syn::{parse_quote, Expr, FnArg, ImplItemFn, Pat, ReturnType, Type};

pub(super) struct Pe {
    pub header: String,
    pub libraries: String,
    pub callbacks: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum Slot {
    Integer(&'static str),
    Pointer,
}

// Resolve the original aliases, not the guest layout aliases: WNDPROC and
// DWORD have the same storage size but only one is an integer parameter.
pub(crate) fn slot<'a>(
    mut ty: &'a Type,
    aliases: &'a BTreeMap<String, Type>,
) -> Result<Slot, String> {
    for _ in 0..=aliases.len() {
        match ty {
            Type::Ptr(_) => return Ok(Slot::Pointer),
            Type::Path(p) if p.qself.is_none() && p.path.get_ident().is_some() => {
                let name = p.path.get_ident().unwrap().to_string();
                if let Some(alias) = aliases.get(&name) {
                    ty = alias;
                    continue;
                }
                return Ok(Slot::Integer(match name.as_str() {
                    "u8" => "uint8_t",
                    "i8" => "int8_t",
                    "u16" => "uint16_t",
                    "i16" => "int16_t",
                    "u32" | "usize" => "uint32_t",
                    "i32" | "isize" => "int32_t",
                    "u64" => "uint64_t",
                    "i64" => "int64_t",
                    _ => return Err(format!("unsupported WoW64 value type {name}")),
                }));
            }
            _ => return Err("unsupported WoW64 parameter or return type".into()),
        }
    }
    Err("cyclic WoW64 type alias".into())
}

impl Slot {
    fn encoding(self) -> &'static str {
        match self {
            Self::Integer(name) => name,
            Self::Pointer => "ptr32",
        }
    }
}

// A stable dispatch key, not an authentication mechanism. Adding an unrelated
// filter must not renumber the functions in an already generated client.
pub(crate) fn tag(signature: impl AsRef<[u8]>) -> u32 {
    signature
        .as_ref()
        .iter()
        .copied()
        .fold(0x811c9dc5, |hash, byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x01000193)
        })
}

struct Method {
    rust: ImplItemFn,
    case: String,
    tag: u32,
    library: String,
}

fn method(import: Import, aliases: &BTreeMap<String, Type>) -> Result<Method, String> {
    let Import {
        dll,
        abi,
        renamed,
        sig,
    } = import;
    let name = sig.ident;
    let dll = dll.value().to_ascii_lowercase();
    let lib = dll.strip_suffix(".dll").ok_or("not a DLL")?;
    let export = export_name(Target::I386, lib, &name.to_string(), renamed)?;
    if abi.value() != "system" || !valid_name(lib) || !valid_name(&export) {
        return Err(format!("unsupported WoW64 import {dll}!{export}"));
    }
    let mut inputs = sig.inputs;
    let mut packed = Vec::<Expr>::new();
    let mut unpacked = Vec::new();
    let mut encodings = Vec::new();
    let mut checks = String::new();
    for (i, arg) in inputs.iter_mut().enumerate() {
        let FnArg::Typed(arg) = arg else {
            return Err("unexpected receiver".into());
        };
        let Pat::Ident(pat) = &*arg.pat else {
            return Err("expected named argument".into());
        };
        let ident = &pat.ident;
        let kind = slot(&arg.ty, aliases)?;
        guest::rewrite(&mut arg.ty)?;
        packed.push(match kind {
            Slot::Integer("uint64_t") => parse_quote!(#ident),
            Slot::Integer(_) => parse_quote!(#ident as u64),
            Slot::Pointer => parse_quote!(u64::from(#ident.addr())),
        });
        let word = i + 2;
        encodings.push(kind.encoding());
        unpacked.push(match kind {
            Slot::Integer(ty) => format!("({ty})words[{word}]"),
            Slot::Pointer => {
                writeln!(
                    checks,
                    "        if (words[{word}] > UINT32_MAX) goto invalid;"
                )
                .unwrap();
                format!("(void *)(uintptr_t)words[{word}]")
            }
        });
    }
    let call = format!("{export}({})", unpacked.join(", "));
    let (ret, value, assignment, encoding): (Type, Expr, String, _) = match sig.output {
        ReturnType::Default => (
            parse_quote!(()),
            parse_quote!(()),
            format!("{call};\n        reply.value = 0;"),
            "void",
        ),
        ReturnType::Type(_, mut ty) => {
            let kind = slot(&ty, aliases)?;
            guest::rewrite(&mut ty)?;
            let (value, cast) = match kind {
                Slot::Integer("uint64_t") => (parse_quote!(__reply.value), ""),
                Slot::Integer(_) => (parse_quote!(__reply.value as #ty), "(uint64_t)"),
                Slot::Pointer => (
                    parse_quote!(Ptr32::from_addr(
                        <u32 as ::core::convert::TryFrom<u64>>::try_from(__reply.value)
                            .map_err(|_| winelib_error::Error::ProtocolMismatch)?
                    )),
                    "(uintptr_t)",
                ),
            };
            (
                *ty,
                value,
                format!("reply.value = {cast}{call};"),
                kind.encoding(),
            )
        }
    };
    let signature = encodings.join(",");
    let tag = tag(format!(
        "wow64-v2:{name}:{lib}!{export}({signature})->{encoding}"
    ));
    let size = 8 * (2 + inputs.len());
    let case = format!("    case 0x{tag:08x}u:\n        if (size != {size}) goto invalid;\n{checks}        {assignment}\n        break;\n");
    let rust = parse_quote! {
        /// # Safety
        /// Use the matching PE32 dispatcher on the active Wine thread. Uphold the
        /// Windows API contract, including validity and lifetimes of guest memory.
        pub unsafe fn #name(&self, #inputs) -> winelib_error::Result<Wow64Result<#ret>> {
            let __reply = unsafe { self.__winelib_invoke(#tag, None, [0, 0, #(#packed),*]) }?;
            Ok(Wow64Result { value: #value, last_error: __reply.last_error })
        }
    };
    Ok(Method {
        rust,
        case,
        tag,
        library: lib.to_owned(),
    })
}

pub(super) fn generate(
    guest: &mut guest::Guest,
    requested: &BTreeSet<&str>,
    app_slot: Option<usize>,
) -> Result<Pe, String> {
    let mut methods = Vec::new();
    let mut cases = String::new();
    let mut libraries = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let mut words = 0;
    for import in guest.imports.drain(..) {
        let name = import.sig.ident.to_string();
        if !requested.contains(name.as_str()) {
            continue;
        }
        words = words.max(2 + import.sig.inputs.len());
        let m = method(import, &guest.aliases).map_err(|e| format!("{name}: {e}"))?;
        if !tags.insert(m.tag) {
            return Err(format!("duplicate WoW64 dispatch key for {name}"));
        }
        libraries.insert(m.library);
        cases.push_str(&m.case);
        methods.push(m.rust);
    }
    if methods.is_empty() {
        return Err("wow64 requires at least one Win32 function".into());
    }
    let host = transport(methods, app_slot);
    guest.code.push_str(&prettyplease::unparse(&host));
    let header = include_str!("dispatch.h.in")
        .replace("@REPLY@", include_str!("reply.h.in"))
        .replace("@WORDS@", &words.to_string())
        .replace("@CASES@", &cases);
    let mut flags = String::new();
    for lib in libraries {
        writeln!(flags, "-l{lib}").unwrap();
    }
    Ok(Pe {
        header,
        libraries: flags,
        callbacks: false,
    })
}

/// Application bindings own a runtime borrow; only standalone output accepts
/// a user-provided transport. Both paths use the same packet and reply checks.
pub(crate) fn transport(methods: Vec<ImplItemFn>, app_slot: Option<usize>) -> syn::File {
    let (mut host, mut implementation, send): (syn::File, syn::ItemImpl, syn::Block) =
        if let Some(slot) = app_slot {
            let (types, implementation) = if methods.is_empty() {
                // A dynamic DLL stores this by value; no second lifetime or public bind().
                (
                    parse_quote! { struct __WinelibBinding<'a> { wine: &'a ::winelib::Wow64 } },
                    parse_quote! { impl __WinelibBinding<'_> {} },
                )
            } else {
                (
                    parse_quote! {
                        pub struct Binding<'a> { wine: &'a ::winelib::Wow64 }
                        pub fn bind(wine: &::winelib::Wow64) -> Binding<'_> { Binding { wine } }
                    },
                    parse_quote! { impl Binding<'_> {} },
                )
            };
            (
                types,
                implementation,
                parse_quote! {{
                    words[0] = self.wine.dispatcher(#slot);
                    words[1] = (u64::from(tag) << 32) | u64::from(self.wine.current_thread_id());
                    unsafe { self.wine.invoke(words) }
                }},
            )
        } else {
            (
                parse_quote! {
                    /// The callback is the PE32 address of the matching generated dispatcher.
                    pub struct Wow64<F> { callback: u64, windows_tid: u32, invoke: F }
                },
                parse_quote! {
                    impl<F: Fn(&[u64]) -> ::core::result::Result<Wow64Reply, i32>> Wow64<F> {
                        /// The transport must copy the reply before re-entering Wine.
                        pub fn new(callback: u64, windows_tid: u32, invoke: F) -> Self {
                            Self { callback, windows_tid, invoke }
                        }
                    }
                },
                parse_quote! {{
                    words[0] = self.callback;
                    words[1] = (u64::from(tag) << 32) | u64::from(self.windows_tid);
                    (self.invoke)(words)
                }},
            )
        };
    host.items.push(parse_quote! {
        /// Transport success does not imply Windows API success.
        pub struct Wow64Result<T> {
            pub value: T,
            pub last_error: u32,
        }
    });
    implementation
        .attrs
        .push(parse_quote!(#[allow(non_snake_case, clippy::too_many_arguments)]));
    implementation.items.push(parse_quote! {
        unsafe fn __winelib_invoke<const N: usize>(&self, tag: u32, callback_max: Option<u64>, mut words: [u64; N]) -> winelib_error::Result<Wow64Reply> {
            unsafe { self.__winelib_exchange(tag, callback_max, &mut words) }
        }
    });
    implementation.items.push(parse_quote! {
        unsafe fn __winelib_exchange(&self, tag: u32, callback_max: Option<u64>, words: &mut [u64]) -> winelib_error::Result<Wow64Reply> {
            let reply = #send.map_err(|status| winelib_error::Error::Transport(winelib_error::NtStatus(status)))?;
            reply.checked(tag, callback_max.is_some_and(|max| reply.value <= max))
        }
    });
    implementation
        .items
        .extend(methods.into_iter().map(syn::ImplItem::Fn));
    host.items.push(syn::Item::Impl(implementation));
    host
}
