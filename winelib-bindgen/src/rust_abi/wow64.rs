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
    width: crate::Paired,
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
                    if self.width == crate::Paired::Pe32 {
                        writeln!(
                            checks,
                            "        if (words[{word}] > UINT32_MAX) goto reject;"
                        )
                        .unwrap();
                    }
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
        let require: syn::Path = match self.width {
            crate::Paired::Pe32 => parse_quote!(::winelib::thread::require_wow64),
            crate::Paired::Pe64 => parse_quote!(::winelib::thread::require_native),
        };
        Ok(parse_quote! {
            #[doc = #doc]
            /// A failed checked conversion or unrecoverable bridge error aborts.
            /// The bridge does not validate arbitrary pointers or the DLL's preconditions.
            ///
            /// # Safety
            /// Uphold the DLL contract, including concurrency, affinity, and
            /// lifetimes of guest memory, code and callback registrations.
            pub unsafe fn #name(&self, #(#params),*) #output {
                #require();
                #check
                let __reply = #call;
                #result
            }
        })
    }
}

fn collect_type_refs(
    ty: &Type,
    defs: &BTreeMap<String, (Ident, &Type)>,
    fields: &BTreeMap<String, Vec<&Type>>,
    seen: &mut BTreeSet<String>,
    queue: &mut Vec<String>,
) {
    match ty {
        Type::Path(p) => {
            if let Some(id) = p.path.get_ident() {
                let name = id.to_string();
                if (defs.contains_key(&name) || fields.contains_key(&name))
                    && seen.insert(name.clone())
                {
                    queue.push(name);
                }
            }
            for seg in &p.path.segments {
                if let PathArguments::AngleBracketed(args) = &seg.arguments {
                    for arg in &args.args {
                        if let GenericArgument::Type(inner) = arg {
                            collect_type_refs(inner, defs, fields, seen, queue);
                        }
                    }
                }
            }
        }
        Type::Ptr(p) => collect_type_refs(&p.elem, defs, fields, seen, queue),
        Type::Array(a) => collect_type_refs(&a.elem, defs, fields, seen, queue),
        Type::Paren(p) => collect_type_refs(&p.elem, defs, fields, seen, queue),
        Type::Group(g) => collect_type_refs(&g.elem, defs, fields, seen, queue),
        Type::BareFn(f) => {
            for input in &f.inputs {
                collect_type_refs(&input.ty, defs, fields, seen, queue);
            }
            if let ReturnType::Type(_, out) = &f.output {
                collect_type_refs(out, defs, fields, seen, queue);
            }
        }
        _ => {}
    }
}

fn referenced_aliases(contract: &Contract) -> Vec<Ident> {
    let mut defs = BTreeMap::new();
    let mut fields = BTreeMap::new();
    for item in &contract.types.items {
        match item {
            Item::Type(t) => {
                defs.insert(t.ident.to_string(), (t.ident.clone(), &*t.ty));
            }
            Item::Struct(s) => {
                fields.insert(
                    s.ident.to_string(),
                    s.fields.iter().map(|f| &f.ty).collect(),
                );
            }
            Item::Union(u) => {
                fields.insert(
                    u.ident.to_string(),
                    u.fields.named.iter().map(|f| &f.ty).collect(),
                );
            }
            _ => {}
        }
    }
    let mut seen = BTreeSet::new();
    let mut queue = Vec::new();
    for alias in contract.exports.values() {
        let name = alias.to_string();
        if defs.contains_key(&name) && seen.insert(name.clone()) {
            queue.push(name);
        }
    }
    for field_tys in fields.values() {
        for &ty in field_tys {
            collect_type_refs(ty, &defs, &fields, &mut seen, &mut queue);
        }
    }
    while let Some(name) = queue.pop() {
        if let Some((_, ty)) = defs.get(&name) {
            collect_type_refs(ty, &defs, &fields, &mut seen, &mut queue);
        } else if let Some(field_tys) = fields.get(&name) {
            for &ty in field_tys {
                collect_type_refs(ty, &defs, &fields, &mut seen, &mut queue);
            }
        }
    }
    defs.into_iter()
        .filter(|(name, _)| seen.contains(name))
        .map(|(_, (id, _))| id)
        .collect()
}

impl Contract {
    pub(crate) fn paired(
        self,
        name: &str,
        optional: &BTreeSet<String>,
        metadata: &[u8],
        app_slot: usize,
        width: crate::Paired,
    ) -> Result<(String, calls::Pe), String> {
        self.api_name(name)?;
        if optional.len() > 32 {
            return Err("WoW64 supports at most 32 optional exports per binding".into());
        }
        let types = Types::new(&self.types.items, guest::Mode::App, width);
        // Include type layouts and symbol policy in every dispatch key. A stale
        // client must not silently use a table with different slot assignments.
        let fingerprint = calls::tag(metadata);
        let prefix = match width {
            crate::Paired::Pe32 => "dll-v2",
            crate::Paired::Pe64 => "dll-pe64-v4",
        };
        let mut key = format!("{prefix}:{name}:{fingerprint}");
        for symbol in self.exports.keys() {
            write!(key, ":{symbol}:{}", u8::from(optional.contains(symbol))).unwrap();
        }
        let mut pair = Pair {
            types,
            width,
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
            if matches!(symbol.as_str(), "load" | "load_resident" | "__release")
                || (width == crate::Paired::Pe32 && symbol == "close")
                || (optional.contains(symbol) && self.exports.contains_key(&probe))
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
        let alias_refs: Vec<syn::Stmt> = referenced_aliases(&self)
            .into_iter()
            .map(|id| parse_quote!(let _: fn(&#id) = |_| {};))
            .collect();
        let mut code = self.guest(guest::Mode::App, width)?;
        if !alias_refs.is_empty() {
            let check_aliases: syn::File = parse_quote! {
                const _: () = { #(#alias_refs)* };
            };
            code.push_str(&prettyplease::unparse(&check_aliases));
        }
        let methods: syn::File = parse_quote! { #(#methods)* };
        let (require, active) = match width {
            crate::Paired::Pe32 => ("require_wow64", "active_wow64"),
            crate::Paired::Pe64 => ("require_native", "active_native"),
        };
        let (available_field, available_init) = if optional.is_empty() {
            ("", "")
        } else {
            ("available: u32,", ", available: high")
        };
        let close_method = match width {
            crate::Paired::Pe32 => {
                "/// Consume the binding on a live Wine thread. Resident modules stay loaded.\n\
                 /// Drop is best-effort and skips retirement outside a live Wine scope.\n\
                 ///\n\
                 /// # Errors\n\
                 ///\n\
                 /// Reports dispatch, reply validation or unload errors. The binding is\n\
                 /// consumed even on failure; do not retry a possibly completed unload.\n\
                 pub fn close(mut self) -> winelib_error::Result<()> { self.__release() }"
            }
            crate::Paired::Pe64 => "",
        };
        let host = include_str!("dll.rs.in")
            .replace("@SLOT@", &app_slot.to_string())
            .replace("@API@", name)
            .replace("@LOAD_HELPER@", &load_helper)
            .replace("@REQUIRE@", require)
            .replace("@ACTIVE@", active)
            .replace("@AVAILABLE_FIELD@", available_field)
            .replace("@AVAILABLE_INIT@", available_init)
            .replace("@CLOSE_METHOD@", close_method)
            .replace("@OPEN@", &open.to_string())
            .replace("@RESIDENT@", &resident.to_string())
            .replace("@CLOSE@", &close.to_string())
            .replace("@NAMES@", &names)
            .replace("@METHODS@", &prettyplease::unparse(&methods));
        code.push_str(&prettyplease::unparse(
            &syn::parse_file(&host).map_err(|e| e.to_string())?,
        ));
        let header = include_str!("dll.h.in")
            .replace("@REPLY@", &calls::reply_header(width))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn paired_pe64_contract_emits_64bit_slots_and_omits_pe32_surface() {
        let dir = std::env::temp_dir().join(format!("winelib-pe64-abi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let source = r#"
            pub type Hook = unsafe extern "system" fn(*mut core::ffi::c_void) -> usize;
            pub type Unused = u32;
            #[repr(C)]
            pub struct Row {
                pub len: usize,
                pub name: *const u8,
                pub hook: Option<Hook>,
            }
            pub type Visit =
                unsafe extern "system" fn(*const Row, Option<Hook>, *mut core::ffi::c_void) -> usize;
            pub type Scale = unsafe extern "system" fn(isize, usize) -> isize;
            pub mod exports {
                pub use super::Visit as visit;
                pub use super::Scale as scale;
            }
        "#;
        let metadata = Metadata::parse(source).unwrap();
        let optional = BTreeSet::from(["scale".to_owned()]);
        let contract = metadata
            .project(&dir.join("opt.raw.rs"), &BTreeSet::new(), &optional)
            .unwrap();
        let (opt_code, opt_pe) = contract
            .paired("Sample", &optional, &metadata.bytes, 0, crate::Paired::Pe64)
            .unwrap();

        assert!(opt_pe.header.contains("WINELIB_PE64_REPLY_V4"));
        assert!(opt_pe.header.contains("sizeof(void *) == 8"));
        // Only the opaque module ID in words[2] keeps its > UINT32_MAX bounds check;
        // pointer arguments in words[3..] do not (while dll.h.in keeps ==/!= UINT32_MAX caps).
        assert_eq!(opt_pe.header.matches("> UINT32_MAX").count(), 1);
        assert!(opt_pe.header.contains("if (words[2] > UINT32_MAX"));
        assert!(!opt_pe.header.contains("words[3] > UINT32_MAX"));
        assert!(!opt_pe.header.contains("words[4] > UINT32_MAX"));
        assert!(!opt_pe.header.contains("words[5] > UINT32_MAX"));
        assert!(opt_code.contains("::winelib::thread::require_native()"));
        assert!(opt_code.contains("::winelib::thread::active_native()"));
        assert!(opt_code.contains("available: u32"));
        assert!(opt_code.contains("Callback64<"));
        assert!(opt_code.contains("pub unsafe fn scale(&self, arg0: isize, arg1: usize) -> Option<isize>"));
        assert!(!opt_code.contains("Ptr32") && !opt_code.contains("ConstPtr32"));
        assert!(!opt_code.contains("allow(dead_code)"));
        assert!(!opt_code.contains("pub fn close("));
        assert!(!opt_code.contains("require_wow64") && !opt_code.contains("active_wow64"));
        assert!(opt_code.contains("fn(&Hook)"));
        assert!(opt_code.contains("fn(&Visit)"));
        assert!(opt_code.contains("fn(&Scale)"));
        assert!(!opt_code.contains("fn(&Unused)"));

        let req_contract = metadata
            .project(&dir.join("req.raw.rs"), &BTreeSet::new(), &BTreeSet::new())
            .unwrap();
        let (req_code, _) = req_contract
            .paired(
                "Strict",
                &BTreeSet::new(),
                &metadata.bytes,
                1,
                crate::Paired::Pe64,
            )
            .unwrap();
        assert!(!req_code.contains("available"));
        assert!(!req_code.contains("allow(dead_code)"));
        assert!(!req_code.contains("pub fn close("));
        let _ = Path::new(&dir);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
