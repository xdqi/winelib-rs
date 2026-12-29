//! Dynamic PE32 calls from the WinMD-projected contract. The guest invokes
//! only its own bound symbols and generated callback trampolines.
use super::*;
use crate::calls::{self, Slot};
use std::fmt::Write;

const CALLBACK: &str = r#"
/* The enclosing bridge routes this one synchronous packet to the Unix table. */
static LONG wd_callback(void *packet);
static void wd_reenter(uint64_t *packet, uint32_t tag)
{
    DWORD tid = GetCurrentThreadId();
    AcquireSRWLockExclusive(&wd_lock);
    struct wd_frame *f = wd_frames;
    while (f && f->module->tid != tid) f = f->next;
    ReleaseSRWLockExclusive(&wd_lock);
    if (!f || f->status || f->tag != tag) return;
    LONG status = wd_callback(packet);
    if (status) f->status = status;
}
"#;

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

fn pack(slot: Slot, value: Expr) -> Expr {
    match slot {
        Slot::Pointer => parse_quote!(u64::from((#value).addr())),
        Slot::Integer("uint64_t") => value,
        Slot::Integer(_) => parse_quote!((#value) as u64),
    }
}

fn unpack(slot: Slot, ty: &Type, value: Expr, invalid: Expr) -> Expr {
    match slot {
        Slot::Pointer => {
            parse_quote!(Ptr32::from_addr(<u32 as ::core::convert::TryFrom<u64>>::try_from(#value).map_err(|_| #invalid)?))
        }
        Slot::Integer("uint64_t") => value,
        Slot::Integer(_) => parse_quote!((#value) as #ty),
    }
}

struct Pair {
    aliases: BTreeMap<String, Type>,
    tags: BTreeSet<u32>,
    key: String,
    cases: String,
    callbacks: String,
    max_args: usize,
    max_callback: usize,
}

impl Pair {
    fn tag(&mut self, op: &str) -> Result<u32, String> {
        let tag = calls::tag(format!("{}:{op}", self.key));
        if tag == 0 || !self.tags.insert(tag) {
            return Err(format!("WoW64 DLL tag collision: {op}"));
        }
        Ok(tag)
    }

    fn result(&self, f: &TypeBareFn) -> Result<(Option<Slot>, Type), String> {
        let ReturnType::Type(_, t) = &f.output else {
            return Ok((None, parse_quote!(())));
        };
        let kind = calls::slot(t, &self.aliases)?;
        let mut ty = (**t).clone();
        guest::rewrite(&mut ty)?;
        Ok((Some(kind), ty))
    }

    fn callback(&self, ty: &Type) -> Option<TypeBareFn> {
        let t = option_inner(ty).unwrap_or(ty);
        let t = match t {
            Type::Path(p) => self.aliases.get(&p.path.get_ident()?.to_string())?,
            _ => t,
        };
        if let Type::BareFn(f) = t {
            Some(f.clone())
        } else {
            None
        }
    }

    // One thunk per parameter, not per signature: identical signatures may
    // carry different closures, and no host function address is a guest value.
    fn trampoline(
        &mut self,
        owner: u32,
        arg: &Ident,
        f: &TypeBareFn,
        nullable: bool,
    ) -> Result<(Type, syn::Arm, String), String> {
        let tag = self.tag(&format!("callback:{owner}:{arg}"))?;
        let stem = format!("wd_cb_{tag}");
        let n = f.inputs.len();
        self.max_callback = self.max_callback.max(n);
        let mut types = Vec::new();
        let mut args = Vec::new();
        let mut params = Vec::new();
        let mut words = String::new();
        for (i, a) in f.inputs.iter().enumerate() {
            let slot = calls::slot(&a.ty, &self.aliases)?;
            let mut ty = a.ty.clone();
            guest::rewrite(&mut ty)?;
            args.push(unpack(
                slot,
                &ty,
                parse_quote!(args[#i]),
                parse_quote!(0xc000000d_u32 as i32),
            ));
            types.push(ty);
            params.push(format!("{} x{i}", c_type(Some(slot))));
            let cast = if matches!(slot, Slot::Pointer) {
                "(uintptr_t)"
            } else {
                "(uint64_t)"
            };
            write!(words, ", {cast}x{i}").unwrap();
        }
        let (slot, ret) = self.result(f)?;
        let c_ret = c_type(slot);
        let c_return = match slot {
            Some(Slot::Pointer) => "return (void *)(uintptr_t)packet[1];".to_string(),
            Some(_) => format!("return ({c_ret})packet[1];"),
            None => String::new(),
        };
        let params = c_arguments(params);
        writeln!(self.callbacks, "typedef {c_ret} (WINAPI *{stem}_t)({params});\nstatic {c_ret} WINAPI {stem}({params})\n{{\n    uint64_t packet[] = {{ ((uint64_t){tag}u << 32) | {n}u, 0{words} }};\n    wd_reenter(packet, {owner}u);\n    {c_return}\n}}").unwrap();
        let handler: Expr = if nullable {
            parse_quote!(#arg.ok_or(0xc000000d_u32 as i32)?)
        } else {
            parse_quote!(#arg)
        };
        let call = parse_quote!((#handler)(#(#args),*));
        let reply: Expr = if let Some(slot) = slot {
            pack(slot, call)
        } else {
            parse_quote!({ #call; 0u64 })
        };
        let ty: Type = parse_quote!(&dyn Fn(#(#types),*) -> #ret);
        let ty = if nullable {
            parse_quote!(Option<#ty>)
        } else {
            ty
        };
        Ok((
            ty,
            parse_quote!(#tag if args.len() == #n => Ok(#reply)),
            stem,
        ))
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
        let mut packed = Vec::<Expr>::new();
        let mut callbacks = Vec::new();
        let mut c_types = Vec::new();
        let mut c_args = Vec::new();
        let mut checks = String::new();
        self.max_args = self.max_args.max(f.inputs.len());
        for (i, input) in f.inputs.iter().enumerate() {
            let arg = ident(&format!("arg{i}"))?;
            let word = i + 3;
            if let Some(cb) = self.callback(&input.ty) {
                let nullable = option_inner(&input.ty).is_some();
                let (ty, arm, stem) = self.trampoline(tag, &arg, &cb, nullable)?;
                params.push(parse_quote!(#arg: #ty));
                callbacks.push(arm);
                c_types.push(format!("{stem}_t"));
                if nullable {
                    packed.push(parse_quote!(u64::from(#arg.is_some())));
                    writeln!(checks, "        if (words[{word}] > 1) goto reject;").unwrap();
                    c_args.push(format!("words[{word}] ? {stem} : NULL"));
                } else {
                    packed.push(parse_quote!(1u64));
                    writeln!(checks, "        if (words[{word}] != 1) goto reject;").unwrap();
                    c_args.push(stem);
                }
                continue;
            }
            let slot = calls::slot(&input.ty, &self.aliases)?;
            let mut ty = input.ty.clone();
            guest::rewrite(&mut ty)?;
            params.push(parse_quote!(#arg: #ty));
            packed.push(pack(slot, parse_quote!(#arg)));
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
        let (slot, ret) = self.result(f)?;
        let call = format!("fn({})", c_args.join(", "));
        let statement = match slot {
            None => format!("{call};"),
            Some(Slot::Pointer) => format!("reply.value = (uintptr_t){call};"),
            Some(_) => format!("reply.value = (uint64_t){call};"),
        };
        let size = 8 * (3 + params.len());
        let c_ret = c_type(slot);
        let c_types = c_arguments(c_types);
        writeln!(self.cases,"    case {tag}u: {{\n        if (size != {size} || !m->symbols[{index}]) goto reject;\n{checks}        {c_ret} (WINAPI *fn)({c_types});\n        memcpy(&fn, &m->symbols[{index}], sizeof(fn));\n        {statement}\n        break;\n    }}").unwrap();
        // Callback errors bypass normal result unpacking. A pointer must still
        // fit in PE32, and a void export never writes its return slot.
        let callback_max: Expr = match (callbacks.is_empty(), slot) {
            (true, _) => parse_quote!(None),
            (_, None) => parse_quote!(Some(0)),
            (_, Some(Slot::Pointer)) => parse_quote!(Some(u64::from(u32::MAX))),
            (_, Some(Slot::Integer(_))) => parse_quote!(Some(u64::MAX)),
        };
        let call: Expr = parse_quote!(unsafe { self.wine.__winelib_invoke(#tag, #callback_max, [0, 0, u64::from(self.module), #(#packed),*]) });
        let call: Expr = if callbacks.is_empty() {
            call
        } else {
            parse_quote!(__winelib_scope::with(&|tag, args| match tag {
                #(#callbacks,)*
                _ => Err(0xc000000d_u32 as i32),
            }, || #call))
        };
        let value: Expr = if let Some(slot) = slot {
            unpack(
                slot,
                &ret,
                parse_quote!(reply.value),
                parse_quote!(winelib_error::Error::ProtocolMismatch),
            )
        } else {
            parse_quote!(())
        };
        let result: Expr =
            parse_quote!(Wow64Result { value: #value, last_error: reply.last_error });
        let (output, check, result): (Type, Option<syn::Stmt>, Expr) = if mask != 0 {
            (
                parse_quote!(Option<Wow64Result<#ret>>),
                Some(parse_quote!(if self.available & #mask == 0 { return Ok(None); })),
                parse_quote!(Some(#result)),
            )
        } else {
            (parse_quote!(Wow64Result<#ret>), None, result)
        };
        Ok(parse_quote! {
            /// # Safety
            /// Uphold the DLL ABI. Keep guest memory live, aligned and accessible.
            /// Callbacks must be synchronous on this thread and must not unwind.
            pub unsafe fn #name(&self, #(#params),*) -> winelib_error::Result<#output> {
                #check
                let reply = #call?;
                Ok(#result)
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
        app_slot: Option<usize>,
    ) -> Result<(String, calls::Pe), String> {
        self.api_name(name)?;
        for reserved in [
            "Wow64",
            "Wow64Reply",
            "Wow64Result",
            "dispatch_callback",
            "__winelib_scope",
            "__winelib_reply",
            "__WinelibBinding",
        ] {
            if name == reserved
                || self.types.items.iter().any(|item| match item {
                    Item::Type(ty) => ty.ident == reserved,
                    Item::Struct(s) => s.ident == reserved,
                    _ => false,
                })
            {
                return Err(format!("reserved WoW64 binding name {reserved}"));
            }
        }
        if optional.len() > 32 {
            return Err("WoW64 supports at most 32 optional exports per binding".into());
        }
        let aliases: BTreeMap<_, _> = self
            .types
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Type(t) => Some((t.ident.to_string(), (*t.ty).clone())),
                _ => None,
            })
            .collect();
        // Include type layouts and symbol policy in every dispatch key. A stale
        // client must not silently use a table with different slot assignments.
        let fingerprint = calls::tag(metadata);
        let mut key = format!("dll-v2:{name}:{fingerprint}");
        for symbol in self.exports.keys() {
            write!(key, ":{symbol}:{}", u8::from(optional.contains(symbol))).unwrap();
        }
        let mut pair = Pair {
            aliases,
            key,
            tags: BTreeSet::new(),
            cases: String::new(),
            callbacks: String::new(),
            max_args: 0,
            max_callback: 0,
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
                methods.push(
                    parse_quote!(pub fn #probe(&self) -> ::core::primitive::bool { self.available & #mask != 0 }),
                );
                mask
            } else {
                0
            };
            let Some(Type::BareFn(f)) = pair.aliases.get(&alias.to_string()).cloned() else {
                return Err(format!("{symbol}: missing WinMD delegate {alias}"));
            };
            methods.push(
                pair.method(index, symbol, &f, mask)
                    .map_err(|e| format!("{symbol}: {e}"))?,
            );
            writeln!(exports, "    {{ \"{symbol}\", {mask}u }},").unwrap();
            write!(names, "\"{symbol}\",").unwrap();
        }
        let mut callbacks = String::new();
        let count = self.exports.len();
        let load_helper = self.load_helper();
        let mut code = self.guest()?;
        code.push_str(&prettyplease::unparse(&calls::transport(vec![], app_slot)));
        if !pair.callbacks.is_empty() {
            callbacks.push_str(CALLBACK);
            callbacks.push_str(&pair.callbacks);
            code.push_str(
                &include_str!("callback.rs.in")
                    .replace("@MAX_ARGS@", &pair.max_callback.to_string()),
            );
        }
        let methods: syn::File = parse_quote! { #(#methods)* };
        let template = include_str!("dll.rs.in");
        let host = if app_slot.is_some() {
            template
                .replace("@GENERIC@", "")
                .replace("@ARG@", "")
                .replace("@BINDING@", "__WinelibBinding<'a>")
                .replace("@CONTEXT@", "&'a ::winelib::Wow64")
                .replace("@BIND@", "let wine = __WinelibBinding { wine };")
        } else {
            template
                .replace(
                    "@GENERIC@",
                    ", F: Fn(&[u64]) -> ::core::result::Result<Wow64Reply, i32>",
                )
                .replace("@ARG@", ", F")
                .replace("@BINDING@", "&'a Wow64<F>")
                .replace("@CONTEXT@", "&'a Wow64<F>")
                .replace("@BIND@", "")
        };
        let host = host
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
            .replace("@CALLBACKS@", &callbacks)
            .replace("@CASES@", &pair.cases)
            .replace("wd_", &format!("winelib_{name}_"))
            .replace("@EXPORTS@", &exports);
        Ok((
            code,
            calls::Pe {
                header,
                libraries: "-lkernel32\n".into(),
                callbacks: !pair.callbacks.is_empty(),
            },
        ))
    }
}
