//! Paired bridge callback expansion. Resolve aliases through target-side trait
//! impls, not the spelling of the type seen by this proc macro.
use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Error, FnArg, ItemFn, ReturnType};

#[derive(Clone, Copy)]
pub enum CallbackKind {
    Pe32,
    Pe64,
    Aarch64,
}

pub fn expand(attr: TokenStream, item: TokenStream, kind: CallbackKind) -> TokenStream {
    parse_macro_input!(attr as syn::parse::Nothing);
    let ItemFn {
        attrs,
        vis,
        sig,
        block,
    } = parse_macro_input!(item as ItemFn);
    if sig.abi.is_some()
        || sig.asyncness.is_some()
        || sig.constness.is_some()
        || !sig.generics.params.is_empty()
        || sig.generics.where_clause.is_some()
        || sig.variadic.is_some()
    {
        return Error::new_spanned(
            sig,
            "expected a non-generic fn or unsafe fn without an explicit ABI",
        )
        .into_compile_error()
        .into();
    }
    let mut types = Vec::new();
    for input in &sig.inputs {
        match input {
            FnArg::Typed(arg) if arg.attrs.is_empty() => types.push(&arg.ty),
            _ => {
                return Error::new_spanned(input, "expected a plain callback parameter")
                    .into_compile_error()
                    .into()
            }
        }
    }
    let name = &sig.ident;
    let inputs = &sig.inputs;
    let unsafety = &sig.unsafety;
    let ret = match &sig.output {
        ReturnType::Default => quote!(()),
        ReturnType::Type(_, ty) => quote!(#ty),
    };
    let signature = quote!(fn(#(#types),*) -> #ret);
    let (word, cb_elf, ad_elf, cb_macho, ad_macho) = match kind {
        CallbackKind::Pe32 => (
            quote!(::winelib::wow64::__CallbackWord),
            "winelib_cb",
            "winelib_ad",
            "__DATA_CONST,__winelib_cb",
            "__DATA,__winelib_ad",
        ),
        CallbackKind::Pe64 => (
            quote!(::winelib::wow64::__CallbackWord64),
            "winelib_cb64",
            "winelib_ad64",
            "__DATA_CONST,__winelib_cb64",
            "__DATA,__winelib_ad64",
        ),
        CallbackKind::Aarch64 => (
            quote!(::winelib::wow64::__CallbackWord64),
            "winelib_cba64",
            "winelib_ada64",
            "__DATA_CONST,__winelib_cba64",
            "__DATA,__winelib_ada64",
        ),
    };
    let indexes = 0..types.len();
    let call = quote!(__winelib_body(#(<#types as #word>::decode(__words[#indexes])?),*));
    let call = if unsafety.is_some() {
        quote!(unsafe { #call })
    } else {
        call
    };

    quote! {
        #(#attrs)*
        #[allow(non_upper_case_globals)]
        #vis const #name: ::winelib::wow64::Token<#signature> = {
            const __RECORD: ::winelib::wow64::__CallbackDescriptor =
                ::winelib::wow64::__CallbackDescriptor::new(
                    ::core::concat!(::core::env!("CARGO_PKG_NAME"), "@", ::core::env!("CARGO_PKG_VERSION"),
                        "::", ::core::module_path!(), "::", ::core::stringify!(#name),
                        "@", ::core::file!(), ":", ::core::line!(), ":", ::core::column!()),
                    ::core::stringify!(#signature),
                    <#ret as #word>::KIND, &[#(<#types as #word>::KIND),*],
                );
            #[cfg_attr(not(test), used)]
            #[cfg_attr(target_os = "macos", unsafe(link_section = #cb_macho))]
            #[cfg_attr(not(target_os = "macos"), unsafe(link_section = #cb_elf))]
            static __INFO: ::winelib::wow64::__CallbackDescriptor = __RECORD;

            unsafe fn __winelib_invoke(
                __expected: &::winelib::wow64::__CallbackDescriptor,
                __arguments: ::core::option::Option<&[::core::primitive::u64]>,
            ) -> ::core::option::Option<::core::primitive::u64> {
                // Check the relocation against the adapter's own compiled
                // identity, not just the two adjacent records. A startup probe
                // must never run user code, even for a zero-argument callback.
                if *__expected != __RECORD { return ::core::option::Option::None; }
                let ::core::option::Option::Some(__words) = __arguments else {
                    return ::core::option::Option::Some(0);
                };
                // The startup probe runs on Wine's small Unix stack. Keep the
                // user's frame in the real invocation on the application stack.
                #[inline(never)]
                #unsafety fn __winelib_body(#inputs) -> #ret #block
                ::core::option::Option::Some(<#ret as #word>::encode(
                    #call, ::core::concat!(::core::stringify!(#name), " callback result"),
                ))
            }

            // Keep relocations out of the read-only descriptor section. Linkers
            // need not give these two sections the same relative order.
            #[cfg_attr(not(test), used)]
            #[cfg_attr(target_os = "macos", unsafe(link_section = #ad_macho))]
            #[cfg_attr(not(target_os = "macos"), unsafe(link_section = #ad_elf))]
            static __ADAPTER: ::winelib::wow64::__CallbackAdapter = unsafe {
                ::winelib::wow64::__CallbackAdapter::new(&__INFO, __RECORD, __winelib_invoke)
            };
            unsafe { ::winelib::wow64::Token::__new(&__ADAPTER) }
        };
    }.into()
}
