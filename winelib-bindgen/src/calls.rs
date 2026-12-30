//! Lower the same selected WinMD signatures to both halves of a WoW64 call.
use crate::{export_name, guest, projection::Types, valid_name, Import, Target};
use std::collections::BTreeSet;
use std::fmt::Write;
use syn::{parse_quote, Expr, FnArg, ItemFn, Pat, ReturnType, Type};

pub(super) struct Pe {
    pub header: String,
    pub libraries: String,
}

#[derive(Clone, Copy)]
pub(crate) enum Slot {
    Integer(&'static str),
    Pointer,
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
    rust: ItemFn,
    case: String,
    tag: u32,
    library: String,
}

fn method(
    import: Import,
    types: &Types,
    app_slot: usize,
    com: &crate::com::Projection,
) -> Result<Method, String> {
    let Import {
        dll,
        abi,
        renamed,
        mut sig,
    } = import;
    let name = sig.ident.clone();
    let dll = dll.value().to_ascii_lowercase();
    let lib = dll.strip_suffix(".dll").ok_or("not a DLL")?;
    let export = export_name(Target::I386, lib, &name.to_string(), renamed)?;
    if name != export.as_str() {
        crate::user32_pointer_signature(&mut sig)?;
    }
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
        let kind = types.slot(&arg.ty)?;
        packed.push(types.pack(&arg.ty, ident, &format!("{name}.{ident}"))?);
        *arg.ty = types.surface(&arg.ty)?;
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
    let call = if lib == "winelib_com" {
        let (interface, method) = com.calls.get(&export).ok_or("unknown COM slot")?;
        checks.push_str("        if (!words[2] || (words[2] & 3u)) goto invalid;\n");
        format!(
            "(({interface} *)(uintptr_t)words[2])->lpVtbl->{method}({})",
            unpacked.join(", ")
        )
    } else {
        format!("{export}({})", unpacked.join(", "))
    };
    let (ret, value, assignment, encoding): (Type, Expr, String, _) = match sig.output {
        ReturnType::Default => (
            parse_quote!(()),
            parse_quote!(()),
            format!("{call};\n        reply.value = 0;"),
            "void",
        ),
        ReturnType::Type(_, ty) => {
            let kind = types.slot(&ty)?;
            let (output, value) =
                types.result(&ty, parse_quote!(__reply.value), &name.to_string())?;
            let cast = match kind {
                Slot::Pointer => "(uintptr_t)",
                _ => "(uint64_t)",
            };
            (
                output,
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
    let case = format!("    case 0x{tag:08x}u:\n        if (size != {size}) goto invalid;\n{checks}        SetLastError(incoming);\n        {assignment}\n        break;\n");
    let call = invoke(app_slot, &name, tag, &packed);
    let (ret, value) = return_clause(ret, value);
    let rust = parse_quote! {
        /// Dispatch a Windows call through the paired PE32 bridge on this thread.
        /// The result is the API's own return value. A bridge failure aborts.
        ///
        /// # Safety
        /// Uphold the Windows API contract, including concurrency, thread
        /// affinity, callback registration and guest memory lifetimes.
        #[allow(non_snake_case, clippy::too_many_arguments, clippy::type_complexity)]
        pub unsafe fn #name(#inputs) #ret {
            let __reply = #call;
            #value
        }
    };
    Ok(Method {
        rust,
        case,
        tag,
        library: lib.to_owned(),
    })
}

// A required void call needs neither an explicit return type nor a final
// expression. Optional void exports must still return Some(()) when present.
pub(crate) fn return_clause(ty: Type, value: Expr) -> (ReturnType, Option<Expr>) {
    if matches!(&ty, Type::Tuple(tuple) if tuple.elems.is_empty()) {
        (ReturnType::Default, None)
    } else {
        (parse_quote!(-> #ty), Some(value))
    }
}

/// Application calls have exactly one dispatch and no transport error channel.
pub(crate) fn invoke(slot: usize, name: &syn::Ident, tag: u32, packed: &[Expr]) -> Expr {
    parse_quote! {
        unsafe { ::winelib::wow64::exchange(#slot, #tag, &mut [0, 0, #(#packed),*]) }
            .unwrap_or_else(|error| ::winelib::fatal(format_args!("{}: {}", stringify!(#name), error)))
    }
}

pub(super) fn generate(
    guest: &mut guest::Guest,
    requested: &BTreeSet<&str>,
    app_slot: usize,
    com: &crate::com::Projection,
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
        let m = method(import, &guest.types, app_slot, com).map_err(|e| format!("{name}: {e}"))?;
        if !tags.insert(m.tag) {
            return Err(format!("duplicate WoW64 dispatch key for {name}"));
        }
        if m.library != "winelib_com" {
            libraries.insert(m.library);
        }
        cases.push_str(&m.case);
        methods.push(m.rust);
    }
    if methods.is_empty() {
        return Err("wow64 requires at least one Win32 function".into());
    }
    let host = parse_quote! { #(#methods)* };
    guest.code.push_str(&prettyplease::unparse(&host));
    let header = include_str!("dispatch.h.in")
        .replace("@CHECKS@", &guest.c_checks)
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
    })
}
