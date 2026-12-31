//! Dynamic PE32 calls from the WinMD-projected contract. The guest invokes
//! only its own bound symbols and generated callback trampolines.
use super::*;
use crate::{
    calls::{self, Slot},
    projection::Types,
};
use std::fmt::Write;

fn c_type(slot: Option<Slot>) -> &'static str {
    match slot {
        Some(Slot::Integer(t)) => t,
        Some(Slot::Pointer) => "void *",
        None => "void",
    }
}

fn c_arguments(params: Vec<String>) -> String {
    if params.is_empty() {
        "void".into()
    } else {
        params.join(", ")
    }
}

struct Pair {
    types: Types,
    app_slot: usize,
    tags: BTreeSet<u32>,
    key: String,
    cases: String,
    max_args: usize,
}

impl Pair {
    fn tag(&mut self, op: &str) -> Result<u32, String> {
        let tag = calls::tag(format!("{}:{op}", self.key));
        if tag == 0 || !self.tags.insert(tag) {
            return Err(format!("WoW64 DLL tag collision: {op}"));
        }
        Ok(tag)
    }

    fn method(
        &mut self,
        index: usize,
        symbol: &str,
        f: &TypeBareFn,
        mask: u32,
    ) -> Result<syn::ImplItemFn, String> {
        let name = ident(symbol)?;
        let tag = self.tag(&format!("call:{symbol}"))?;
        let mut params = Vec::<syn::FnArg>::new();
        let mut packed = vec![parse_quote!(u64::from(self.module))];
        let mut c_types = Vec::new();
        let mut c_args = Vec::new();
        let mut checks = String::new();
        self.max_args = self.max_args.max(f.inputs.len());
        for (i, input) in f.inputs.iter().enumerate() {
            let arg = ident(&format!("arg{i}"))?;
            let word = i + 3;
            let slot = self.types.slot(&input.ty)?;
            let ty = self.types.surface(&input.ty)?;
            params.push(parse_quote!(#arg: #ty));
            packed.push(
                self.types
                    .pack(&input.ty, &arg, &format!("{symbol}.{arg}"))?,
            );
            c_types.push(c_type(Some(slot)).to_string());
            c_args.push(match slot {
                Slot::Integer(t) => format!("({t})words[{word}]"),
                Slot::Pointer => {
                    writeln!(
                        checks,
                        "        if (words[{word}] > UINT32_MAX) goto reject;"
                    )
                    .unwrap();
                    format!("(void *)(uintptr_t)words[{word}]")
                }
            });
        }
        let (slot, ret, value): (Option<Slot>, Type, Expr) = match &f.output {
            ReturnType::Default => (None, parse_quote!(()), parse_quote!(())),
            ReturnType::Type(_, ty) => {
                let slot = self.types.slot(ty)?;
                let (ret, value) = self.types.result(ty, parse_quote!(__reply.value), symbol)?;
                (Some(slot), ret, value)
            }
        };
        let call = format!("fn({})", c_args.join(", "));
        let statement = match slot {
            None => format!("{call};"),
            Some(Slot::Pointer) => format!("reply.value = (uintptr_t){call};"),
            Some(_) => format!("reply.value = (uint64_t){call};"),
        };
        let size = 8 * (3 + params.len());
        let c_ret = c_type(slot);
        let c_types = c_arguments(c_types);
        writeln!(self.cases,"    case {tag}u: {{\n        if (size != {size} || !m->symbols[{index}]) goto reject;\n{checks}        {c_ret} (WINAPI *fn)({c_types});\n        memcpy(&fn, &m->symbols[{index}], sizeof(fn));\n        SetLastError(incoming);\n        {statement}\n        break;\n    }}").unwrap();
        let call = calls::invoke(self.app_slot, &name, tag, &packed);
        let (output, check, result): (Type, Option<syn::Stmt>, Expr) = if mask != 0 {
            (
                parse_quote!(Option<#ret>),
                Some(parse_quote!(if self.available & #mask == 0 { return None; })),
                parse_quote!(Some(#value)),
            )
        } else {
            (ret, None, value)
        };
        let (output, result) = calls::return_clause(output, result);
        let doc = super::export_doc(mask != 0);
        Ok(parse_quote! {
            #[doc = #doc]
            /// A failed checked conversion or unrecoverable bridge error aborts.
            /// The bridge does not validate arbitrary pointers or the DLL's preconditions.
            ///
            /// # Safety
            /// Uphold the DLL contract, including concurrency, affinity, and
            /// lifetimes of guest memory, code and callback registrations.
            pub unsafe fn #name(&self, #(#params),*) #output {
                ::winelib::thread::require_wow64();
                #check
                let __reply = #call;
                #result
            }
        })
    }
}

impl Contract {
    pub(crate) fn wow64(
        self,
        name: &str,
        optional: &BTreeSet<String>,
        metadata: &[u8],
        app_slot: usize,
    ) -> Result<(String, calls::Pe), String> {
        self.api_name(name)?;
        if optional.len() > 32 {
            return Err("WoW64 supports at most 32 optional exports per binding".into());
        }
        let types = Types::new(&self.types.items, guest::Mode::App);
        // Include type layouts and symbol policy in every dispatch key. A stale
        // client must not silently use a table with different slot assignments.
        let fingerprint = calls::tag(metadata);
        let mut key = format!("dll-v2:{name}:{fingerprint}");
        for symbol in self.exports.keys() {
            write!(key, ":{symbol}:{}", u8::from(optional.contains(symbol))).unwrap();
        }
        let mut pair = Pair {
            types,
            app_slot,
            key,
            tags: BTreeSet::new(),
            cases: String::new(),
            max_args: 0,
        };
        let open = pair.tag("open")?;
        let resident = pair.tag("open_resident")?;
        let close = pair.tag("close")?;
        let mut methods = Vec::<syn::ImplItemFn>::new();
        let mut names = String::new();
        let mut exports = String::new();
        for (index, (symbol, alias)) in self.exports.iter().enumerate() {
            let probe = format!("has_{symbol}");
            if matches!(
                symbol.as_str(),
                "load" | "load_resident" | "close" | "__release"
            ) || (optional.contains(symbol) && self.exports.contains_key(&probe))
            {
                return Err(format!("export {symbol} conflicts with a generated method"));
            }
            let mask = if let Some(bit) = optional.iter().position(|v| v == symbol) {
                let mask = 1u32 << bit;
                let probe = ident(&probe)?;
                methods.push(parse_quote! {
                    /// Whether this optional export was resolved when the DLL was loaded.
                    pub fn #probe(&self) -> ::core::primitive::bool { self.available & #mask != 0 }
                });
                mask
            } else {
                0
            };
            let Some(Type::BareFn(f)) = pair.types.aliases.get(&alias.to_string()).cloned() else {
                return Err(format!("{symbol}: missing WinMD delegate {alias}"));
            };
            methods.push(
                pair.method(index, symbol, &f, mask)
                    .map_err(|e| format!("{symbol}: {e}"))?,
            );
            writeln!(exports, "    {{ \"{symbol}\", {mask}u }},").unwrap();
            write!(names, "\"{symbol}\",").unwrap();
        }
        let count = self.exports.len();
        let load_helper = self.load_helper();
        let mut code = self.guest(guest::Mode::App)?;
        let methods: syn::File = parse_quote! { #(#methods)* };
        let host = include_str!("dll.rs.in")
            .replace("@SLOT@", &app_slot.to_string())
            .replace("@API@", name)
            .replace("@LOAD_HELPER@", &load_helper)
            .replace("@OPEN@", &open.to_string())
            .replace("@RESIDENT@", &resident.to_string())
            .replace("@CLOSE@", &close.to_string())
            .replace("@NAMES@", &names)
            .replace("@METHODS@", &prettyplease::unparse(&methods));
        code.push_str(&prettyplease::unparse(
            &syn::parse_file(&host).map_err(|e| e.to_string())?,
        ));
        let header = include_str!("dll.h.in")
            .replace("@REPLY@", include_str!("../reply.h.in"))
            .replace("@OPEN@", &format!("{open}u"))
            .replace("@RESIDENT@", &format!("{resident}u"))
            .replace("@CLOSE@", &format!("{close}u"))
            .replace("@COUNT@", &count.to_string())
            .replace("@WORDS@", &(pair.max_args + 3).to_string())
            .replace("@CASES@", &pair.cases)
            .replace("wd_", &format!("winelib_{name}_"))
            .replace("@EXPORTS@", &exports);
        Ok((
            code,
            calls::Pe {
                header,
                libraries: "-lkernel32\n".into(),
            },
        ))
    }
}
