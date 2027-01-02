//! Pair the WinMD declaration with its erased vtable slot. Direction is
//! explicit: neither a writable pointer nor an HRESULT implies a getter.
use super::{winmd, Interface, Metadata, MethodSelection};
use std::collections::{BTreeMap, BTreeSet};
use syn::{parse_quote, spanned::Spanned, Expr, FnArg, Ident, Item, Stmt, Type, TypeBareFn};
use windows_metadata::{reader::ParamDirection, Type as Ty};

/// Explicit S_OK-only contract for `Bindgen::com_typed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComReturn {
    /// No outputs.
    Status,
    /// One trailing `[out] UINT*` (or equivalent).
    U32,
    /// One trailing `[out] BOOL*`. Retain the original 32-bit value.
    Bool,
    /// One trailing `[out] I**`; infer I from the method, not the erased slot.
    Interface,
    /// One trailing `[out] BSTR*` owned by the caller on success.
    Bstr,
    /// An `[in, out] BOOL*` immediately before an `[out] DWORD*`.
    InOutBoolU32,
}

#[derive(Clone, Copy)]
pub(crate) enum Contract {
    Legacy(ComReturn),
    Explicit(ComReturn),
    StatusOrScalar,
    Owned,
}

impl Contract {
    pub(super) fn resolve(
        self,
        md: &Metadata,
        name: &str,
        id: &str,
        owners: &mut Vec<Interface>,
    ) -> Result<ComReturn, String> {
        if let Self::Legacy(kind) = self {
            return Ok(kind);
        }
        let err = || {
            format!("cannot infer COM contract for {name}.{id}; check s_ok vs s_ok_owned or use an explicit typed contract or raw call")
        };
        let params = winmd::parameters(name, md.table(name)?, id).ok_or_else(err)?;
        for param in &params {
            let ty = match &param.ty {
                Ty::PtrMut(ty, 1) => ty.as_ref(),
                ty => ty,
            };
            if let Ty::ClassName(n) = ty {
                if n.namespace == "Windows.Win32"
                    && n.generics.is_empty()
                    && !owners.iter().any(|i| i.name == n.name)
                {
                    owners.push(Interface {
                        name: n.name.clone(),
                        header: String::new(),
                        methods: vec![],
                        sink: false,
                    });
                }
            }
        }
        if let Self::Explicit(kind) = self {
            return Ok(kind);
        }
        // Suggest only a contract. Method::parse still checks the full semantic
        // signature and the independent erased ABI, including all inputs.
        let Some((last, inputs)) = params.split_last() else {
            return if matches!(self, Self::StatusOrScalar) {
                Ok(ComReturn::Status)
            } else {
                Err(err())
            };
        };
        if !matches!(last.ty, Ty::PtrMut(..)) && matches!(self, Self::StatusOrScalar) {
            return Ok(ComReturn::Status);
        }
        let Ty::PtrMut(ty, 1) = &last.ty else {
            return Err(err());
        };
        if last.direction != ParamDirection::Output {
            return Err(err());
        }
        let boolean = Ty::value_named("Windows.Win32", "BOOL");
        match (self, ty.as_ref()) {
            (Self::Owned, Ty::ClassName(_)) => Ok(ComReturn::Interface),
            (Self::Owned, ty) if *ty == Ty::value_named("Windows.Win32", "BSTR") => {
                Ok(ComReturn::Bstr)
            }
            (Self::StatusOrScalar, Ty::U32)
                if inputs
                    .last()
                    .is_some_and(|p| p.direction == ParamDirection::InputOutput) =>
            {
                Ok(ComReturn::InOutBoolU32)
            }
            (Self::StatusOrScalar, Ty::U32) => Ok(ComReturn::U32),
            (Self::StatusOrScalar, ty) if *ty == boolean => Ok(ComReturn::Bool),
            _ => Err(err()),
        }
    }
}

type Key = (String, String);
pub(super) struct Methods {
    pending: BTreeMap<Key, (Contract, bool)>,
    methods: BTreeMap<Key, Method>,
    calls: Vec<Item>,
}
impl Methods {
    pub fn new(requests: &[MethodSelection], scalar: &[Key]) -> Result<Self, String> {
        let mut pending = BTreeMap::new();
        for (name, method, kind, reason) in requests {
            if reason.as_ref().is_some_and(|r| {
                r.trim().is_empty()
                    || matches!(
                        kind,
                        Contract::Explicit(ComReturn::Status) | Contract::Legacy(ComReturn::Status)
                    )
            }) {
                return Err(format!(
                    "COM output override requires an output and a reason: {name}.{method}"
                ));
            }
            let key = (name.clone(), method.clone());
            if scalar.contains(&key) || pending.insert(key, (*kind, reason.is_some())).is_some() {
                return Err(format!("duplicate typed COM method {name}.{method}"));
            }
        }
        Ok(Self {
            pending,
            methods: BTreeMap::new(),
            calls: vec![],
        })
    }
    pub fn requested(&mut self, name: &str, id: &str) -> Option<(Contract, bool)> {
        self.pending.remove(&(name.into(), id.into()))
    }
    pub fn insert(&mut self, name: &str, id: &str, method: Method, forward: bool) {
        if forward {
            self.calls.push(method.forward(name, id));
        }
        self.methods.insert((name.into(), id.into()), method);
    }
    pub fn get(&self, name: &str, method: &Ident) -> Option<&Method> {
        self.methods.get(&(name.into(), method.to_string()))
    }
    pub fn forward(
        &self,
        filters: &BTreeSet<String>,
        paired: Option<crate::Paired>,
    ) -> Result<String, String> {
        if let Some((name, id)) = self.pending.keys().next() {
            return Err(format!("unavailable typed COM method {name}.{id}"));
        }
        let mut code = String::new();
        if self.methods.values().any(|m| m.kind == ComReturn::Bstr) {
            for import in ["SysStringLen", "SysFreeString"] {
                if !filters.iter().any(|f| f.rsplit('.').next() == Some(import)) {
                    return Err(format!("BSTR projection requires {import}"));
                }
            }
            code.push_str(include_str!("bstr.rs.in"));
            if filters
                .iter()
                .any(|f| f.rsplit('.').next() == Some("SysAllocStringLen"))
            {
                code.push_str(include_str!("alloc_bstr.rs.in"));
            }
            code.push_str(if paired == Some(crate::Paired::Pe32) {
                "fn check_units(p: *const u16, n: usize) { unsafe { ::winelib::ConstPtr32::try_from_ptr(p).and_then(|p| p.try_with_slice(n as u32, |_| ())).expect(\"invalid BSTR extent\"); } }\n"
            } else { "fn check_units(_: *const u16, _: usize) {}\n" });
        }
        code.push_str(&prettyplease::unparse(&syn::File {
            shebang: None,
            attrs: vec![],
            items: self.calls.clone(),
        }));
        Ok(code)
    }
}

fn interface(ty: &Ty, selected: &[Interface]) -> Option<Ident> {
    let Ty::ClassName(n) = ty else { return None };
    // Selections are verified Win32 interfaces, including the declaring
    // interface for Self and the intrinsic IUnknown when explicitly selected.
    if n.namespace != "Windows.Win32"
        || !n.generics.is_empty()
        || !selected.iter().any(|s| s.name == n.name)
    {
        return None;
    }
    syn::parse_str(&n.name).ok()
}

fn scalar(ty: &Ty, abi: &Type) -> bool {
    match ty {
        Ty::U32 => *abi == parse_quote!(u32),
        Ty::I32 => *abi == parse_quote!(i32),
        Ty::USize => *abi == parse_quote!(usize),
        Ty::ISize => *abi == parse_quote!(isize),
        _ => false,
    }
}

pub(super) struct Method {
    kind: ComReturn,
    result: Type,
    inputs: Vec<FnArg>,
    call_args: Vec<Expr>,
    callback_args: Vec<Expr>,
    callback_setup: Vec<Stmt>,
}
impl Method {
    pub fn parse(
        md: &Metadata,
        selected: &[Interface],
        name: &str,
        id: &str,
        slot: &TypeBareFn,
        kind: ComReturn,
        override_output: bool,
    ) -> Result<Self, String> {
        let err = || format!("unsupported or mismatched typed signature {name}.{id} ({kind:?})");
        let mut params = winmd::parameters(name, md.table(name)?, id).ok_or_else(err)?;
        let boolean = Ty::value_named("Windows.Win32", "BOOL");
        let mut raw = slot
            .inputs
            .iter()
            .skip(1)
            .map(|a| &a.ty)
            .collect::<Vec<_>>();
        // No scalar contract accounts for a buffer length or partial metadata.
        if params.iter().any(|p| p.buffer_or_incomplete || p.reserved) {
            return Err(format!(
                "unsupported buffer, incomplete or reserved parameter on {name}.{id}"
            ));
        }
        let result: Type = if kind == ComReturn::Status {
            parse_quote!(())
        } else {
            let out = raw.pop().ok_or_else(err)?;
            let param = params.pop().ok_or_else(err)?;
            let Ty::PtrMut(pointee, 1) = param.ty else {
                return Err(err());
            };
            if param.optional {
                return Err(err());
            }
            let conflict = matches!(
                param.direction,
                ParamDirection::Input | ParamDirection::InputOutput
            );
            if conflict != override_output {
                return Err(format!("COM output direction mismatch on {name}.{id}: WinMD {:?}, override={override_output}", param.direction));
            }
            match kind {
                ComReturn::U32 | ComReturn::InOutBoolU32
                    if *out == parse_quote!(*mut u32) && *pointee == Ty::U32 =>
                {
                    parse_quote!(u32)
                }
                ComReturn::Bool if *out == parse_quote!(*mut i32) && *pointee == boolean => {
                    parse_quote!(i32)
                }
                ComReturn::Bstr
                    if *out == parse_quote!(*mut *mut core::ffi::c_void)
                        && *pointee == Ty::value_named("Windows.Win32", "BSTR") =>
                {
                    parse_quote!(BSTR)
                }
                ComReturn::Interface if *out == parse_quote!(*mut *mut core::ffi::c_void) => {
                    let ty = interface(&pointee, selected).ok_or_else(err)?;
                    parse_quote!(#ty)
                }
                _ => return Err(err()),
            }
        };
        if params.len() != raw.len() {
            return Err(err());
        }
        let mut m = Self {
            kind,
            result,
            inputs: vec![],
            call_args: vec![],
            callback_args: vec![],
            callback_setup: vec![],
        };
        let n = raw.len();
        if kind == ComReturn::InOutBoolU32 && n == 0 {
            return Err(err());
        }
        for (i, (abi, param)) in raw.into_iter().zip(params).enumerate() {
            let arg = Ident::new(&format!("arg{i}"), abi.span());
            // As in windows-bindgen, an unspecified by-value BOOL or interface
            // has no writable argument storage. Do not apply this to pointers.
            let input = matches!(
                param.direction,
                ParamDirection::Input | ParamDirection::Unspecified
            );
            if kind == ComReturn::InOutBoolU32 && i + 1 == n {
                if *abi != parse_quote!(*mut i32)
                    || param.optional
                    || !matches!(
                        param.direction,
                        ParamDirection::InputOutput | ParamDirection::Unspecified
                    )
                    || param.ty != Ty::PtrMut(Box::new(boolean.clone()), 1)
                {
                    return Err(err());
                }
                m.inputs.push(parse_quote!(inout: &mut i32));
                m.call_args.push(parse_quote!(&mut *temp));
                m.callback_args.push(parse_quote!(&mut temp));
            } else if !input {
                return Err(err());
            } else if *abi == parse_quote!(*mut core::ffi::c_void) {
                let ty = interface(&param.ty, selected).ok_or_else(err)?;
                m.inputs.push(parse_quote!(#arg: Option<&#ty>));
                m.call_args
                    .push(parse_quote!(#arg.map_or(core::ptr::null_mut(), Interface::as_raw)));
                // A local non-dropping view: retaining a callback argument requires Clone.
                m.callback_setup.push(parse_quote!(let #arg = NonNull::new(#arg).map(|p|core::mem::ManuallyDrop::new(#ty(Owned(p))));));
                m.callback_args.push(parse_quote!(#arg.as_deref()));
            } else if param.optional {
                return Err(err());
            } else if *abi == parse_quote!(i32) && param.ty == boolean {
                m.inputs.push(parse_quote!(#arg: bool));
                m.call_args.push(parse_quote!(i32::from(#arg)));
                m.callback_args.push(parse_quote!(#arg != 0));
            } else if scalar(&param.ty, abi) {
                m.inputs.push(parse_quote!(#arg: #abi));
                m.call_args.push(parse_quote!(#arg));
                m.callback_args.push(parse_quote!(#arg));
            } else {
                return Err(err());
            }
        }
        Ok(m)
    }

    fn forward(&self, name: &str, id: &str) -> Item {
        let owner = Ident::new(name, self.result.span());
        let method = Ident::new(id, self.result.span());
        let raw = Ident::new(&format!("{name}_{id}"), self.result.span());
        let args = &self.inputs;
        let mut pass = self.call_args.clone();
        let result = &self.result;
        let mut before = Vec::<Stmt>::new();
        let mut after = Vec::<Stmt>::new();
        if self.kind == ComReturn::InOutBoolU32 {
            before.push(parse_quote!(let mut temp=mem::new(*inout).map_err(|_|E_OUTOFMEMORY)?;));
            after.push(parse_quote!(*inout=*temp;));
        }
        let value: Expr = if self.kind == ComReturn::Status {
            parse_quote!(Ok(()))
        } else {
            let init: Expr = match self.kind {
                ComReturn::U32 | ComReturn::InOutBoolU32 => parse_quote!(u32::MAX),
                ComReturn::Bool => parse_quote!(0i32),
                _ => parse_quote!(Slot::default()),
            };
            before.push(parse_quote!(let mut out=mem::new(#init).map_err(|_|E_OUTOFMEMORY)?;));
            pass.push(parse_quote!(&mut *out));
            match self.kind {
                ComReturn::Interface => parse_quote!(unsafe { #result::from_raw(unpack(*out)) }),
                ComReturn::Bstr => parse_quote!(Ok(unsafe { BSTR::from_raw(unpack(*out)) })),
                _ => parse_quote!(Ok(*out)),
            }
        };
        parse_quote! {
            impl #owner {
                /// # Safety
                /// Honor the selected SDK method's contracts and apartment lifetime.
                pub unsafe fn #method(&self, #(#args),*) -> Result<#result> {
                    #(#before)*
                    let hr=unsafe {super::#raw(self.as_raw(),#(#pass),*)};
                    if hr!=0 {return Err(hr);}
                    #(#after)*
                    #value
                }
            }
        }
    }
    pub fn callback(
        &self,
        implementation: &Ident,
        method: &Ident,
        params: &[Ident],
    ) -> (syn::TraitItemFn, syn::Block) {
        let result = &self.result;
        let args = &self.inputs;
        let trait_method = parse_quote!(fn #method(&self,#(#args),*) -> Result<#result>;);
        let mut setup = Vec::<Stmt>::new();
        let mut publish = Vec::<Stmt>::new();
        if self.kind != ComReturn::Status {
            let out = params.last().unwrap();
            setup.push(parse_quote!(if #out.is_null(){return E_POINTER;}));
            if self.kind == ComReturn::InOutBoolU32 {
                let io = &params[params.len() - 2];
                // Both aligned slots are four bytes; aliasing cannot preserve
                // the input on failure and publish a distinct output on success.
                setup.push(parse_quote!(if #io.cast::<u32>() == #out {return E_INVALIDARG;}));
            }
            setup.push(parse_quote!(unsafe { *#out=Default::default(); }));
            if self.kind == ComReturn::InOutBoolU32 {
                let io = &params[params.len() - 2];
                setup.push(parse_quote!(if #io.is_null(){return E_POINTER;}));
                setup.push(parse_quote!(let mut temp=unsafe{*#io};));
                publish.push(parse_quote!(unsafe{*#io=temp;}));
            }
            let expr: Expr = match self.kind {
                ComReturn::Interface | ComReturn::Bstr => {
                    parse_quote!(::winelib::abi(value.into_raw()))
                }
                _ => parse_quote!(value),
            };
            publish.push(parse_quote!(unsafe { *#out=#expr; }));
        }
        let borrow = &self.callback_setup;
        let pass = &self.callback_args;
        let ok: syn::Pat = if self.kind == ComReturn::Status {
            parse_quote!(())
        } else {
            parse_quote!(value)
        };
        let body = parse_quote!({
            let target=unsafe {target::<dyn #implementation>(this)};
            #(#setup)*
            #(#borrow)*
            match target.#method(#(#pass),*) {
                Ok(#ok)=>{#(#publish)* 0},
                Err(0)=>0x8000ffffu32 as i32,
                Err(hr)=>hr,
            }
        });
        (trait_method, body)
    }
}
