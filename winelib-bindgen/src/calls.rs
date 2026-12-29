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
                    parse_quote!(Ptr32::from_addr(__reply.value as u32)),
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
        "wow64-v1:{name}:{lib}!{export}({signature})->{encoding}"
    ));
    let size = 8 * (2 + inputs.len());
    let case = format!("    case 0x{tag:08x}u:\n        if (size != {size}) goto invalid;\n{checks}        {assignment}\n        break;\n");
    let rust = parse_quote! {
        /// # Safety
        /// Use the matching PE32 dispatcher on the active Wine thread. Uphold the
        /// Windows API contract, including validity and lifetimes of guest memory.
        pub unsafe fn #name(&self, #inputs) -> Result<Wow64Result<#ret>, i32> {
            let __reply = self.__winelib_invoke(#tag, [0, 0, #(#packed),*])?;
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

pub(super) fn generate(guest: &mut guest::Guest, requested: &BTreeSet<&str>) -> Result<Pe, String> {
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
    let host = transport(methods);
    guest.code.push_str(&prettyplease::unparse(&host));
    let header = include_str!("dispatch.h.in")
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

pub(crate) fn transport(methods: Vec<ImplItemFn>) -> syn::File {
    let host: syn::File = parse_quote! {
        /// Reply copied out of the PE32 callback stack by the synchronous transport.
        #[repr(C)]
        #[derive(Clone, Copy)]
        pub struct Wow64Reply {
            pub value: u64,
            pub last_error: u32,
            pub tag: u32,
        }
        /// Transport success does not imply Windows API success.
        pub struct Wow64Result<T> {
            pub value: T,
            pub last_error: u32,
        }
        /// The callback is the PE32 address of the matching generated dispatcher.
        pub struct Wow64<F> {
            callback: u64,
            windows_tid: u32,
            invoke: F,
        }
        #[allow(non_snake_case, clippy::too_many_arguments)]
        impl<F: Fn(&[u64]) -> Result<Wow64Reply, i32>> Wow64<F> {
            /// The transport must synchronously copy the reply before re-entering Wine.
            pub fn new(callback: u64, windows_tid: u32, invoke: F) -> Self {
                Self { callback, windows_tid, invoke }
            }

            // Wine consumes the first word as dispatch_callback_params.callback.
            fn __winelib_invoke<const N: usize>(&self, tag: u32, mut words: [u64; N]) -> Result<Wow64Reply, i32> {
                self.__winelib_exchange(tag, &mut words)
            }

            fn __winelib_exchange(&self, tag: u32, words: &mut [u64]) -> Result<Wow64Reply, i32> {
                words[0] = self.callback;
                words[1] = (u64::from(tag) << 32) | u64::from(self.windows_tid);
                let reply = (self.invoke)(words)?;
                if reply.tag != tag {
                    return Err(0xc000000d_u32 as i32);
                }
                Ok(reply)
            }
            #(#methods)*
        }
    };
    host
}
