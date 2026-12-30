//! Windows callback entry points for Linux Winelib applications.

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{parse_macro_input, Error, FnArg, ItemFn, ReturnType};

/// Define a non-unwinding Windows callback. Write a plain `fn` or `unsafe fn`
/// without an explicit ABI. The result uses `win64` on x86-64 and `stdcall`
/// with a realigning entry point on i386.
///
/// On i386 use integer types up to 64 bits, `bool`, `f32`, `f64`, thin raw
/// pointers or aliases of those types. The return type can also be `()`.
/// Matching the caller's signature and the lifetime of borrowed data remains
/// the application's responsibility.
///
/// ```compile_fail
/// #[winelib_macros::callback]
/// extern "C" fn wrong_abi() {}
/// ```
#[proc_macro_attribute]
pub fn callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    parse_macro_input!(attr as syn::parse::Nothing);
    let function = parse_macro_input!(item as ItemFn);
    expand(function).unwrap_or_else(|err| err.into_compile_error().into())
}

fn expand(function: ItemFn) -> syn::Result<TokenStream> {
    let sig = &function.sig;
    if sig.abi.is_some()
        || sig.asyncness.is_some()
        || sig.constness.is_some()
        || !sig.generics.params.is_empty()
        || sig.generics.where_clause.is_some()
        || sig.variadic.is_some()
    {
        return Err(Error::new_spanned(
            sig,
            "expected a non-generic fn or unsafe fn without an explicit ABI",
        ));
    }
    let mut types = Vec::new();
    for arg in &sig.inputs {
        match arg {
            FnArg::Typed(arg) if arg.attrs.is_empty() => types.push(&arg.ty),
            _ => {
                return Err(Error::new_spanned(
                    arg,
                    "expected a plain callback parameter",
                ))
            }
        }
    }
    let attrs = &function.attrs;
    let vis = &function.vis;
    let body = &function.block;
    let unsafety = &sig.unsafety;
    let name = &sig.ident;
    let args = &sig.inputs;
    let output = &sig.output;
    let result = match output {
        ReturnType::Default => quote!(()),
        ReturnType::Type(_, ty) => quote!(#ty),
    };
    let scalars = [
        "bool", "i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "isize", "usize", "f32",
        "f64",
    ]
    .map(|name| format_ident!("{name}"));

    Ok(quote! {
        #[cfg(not(all(target_os = "linux", target_env = "gnu", any(
            all(target_arch = "x86_64", target_pointer_width = "64"),
            all(target_arch = "x86", target_pointer_width = "32"),
        ))))]
        ::core::compile_error!("Winelib callbacks require x86-64 or i686 GNU/Linux");

        #[cfg(target_arch = "x86_64")]
        #(#attrs)*
        #vis #unsafety extern "win64" fn #name(#args) #output #body

        #[cfg(target_arch = "x86")]
        #(#attrs)*
        #[unsafe(naked)]
        #vis #unsafety extern "stdcall" fn #name(#(_: #types),*) #output {
            #unsafety extern "stdcall" fn __winelib_body(#args) #output #body

            // Compute this in the target crate, not on the proc-macro host.
            // Reject aggregates: a hidden return pointer would also change ret N.
            const __WINELIB_BYTES: usize = {
                trait WinelibScalar {}
                #(impl WinelibScalar for ::core::primitive::#scalars {})*
                impl<T> WinelibScalar for *const T {}
                impl<T> WinelibScalar for *mut T {}
                impl WinelibScalar for () {}
                const fn slot<T: WinelibScalar>() -> usize {
                    let size = ::core::mem::size_of::<T>();
                    assert!(size != 0, "empty callback parameter");
                    size.next_multiple_of(4)
                }
                const fn check_return<T: WinelibScalar>() {}
                check_return::<#result>();
                let bytes = 0usize #(+ slot::<#types>())*;
                assert!(bytes <= u16::MAX as usize, "too many stdcall parameters");
                bytes
            };

            // SAFETY: EBP anchors the caller's frame. Copy the original dword
            // slots from [ebp+8..] to an aligned outgoing frame. Only EAX/ECX
            // and the saved EBP are touched. After the inner stdcall, leave
            // discards the alignment gap without touching EDX:EAX or ST(0).
            ::core::arch::naked_asm!(
                "push ebp",
                "mov ebp, esp",
                "sub esp, {bytes}",
                "and esp, -16",
                "mov ecx, {bytes}",
                "test ecx, ecx",
                "jz 3f",
                "2:",
                "mov eax, [ebp + ecx + 4]",
                "mov [esp + ecx - 4], eax",
                "sub ecx, 4",
                "jnz 2b",
                "3:",
                "call {body}",
                "leave",
                "ret {bytes}",
                bytes = const __WINELIB_BYTES,
                body = sym __winelib_body,
            );
        }
    }
    .into())
}

mod callback;

/// Assemble generated COM interfaces on a non-generic STA implementation.
/// Qualify the first interface with its projection module, for example
/// `#[winelib::implement(com::IFoo, com::IBar)]`.
#[proc_macro_attribute]
pub fn implement(attr: TokenStream, item: TokenStream) -> TokenStream {
    let interfaces = parse_macro_input!(attr with syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated);
    let input = parse_macro_input!(item as syn::ItemStruct);
    let name = &input.ident;
    if !input.generics.params.is_empty() || input.generics.where_clause.is_some() {
        return Error::new_spanned(name, "implement requires a concrete struct")
            .into_compile_error()
            .into();
    }
    let Some(first) = interfaces.first() else {
        return Error::new_spanned(name, "implement requires an interface")
            .into_compile_error()
            .into();
    };
    if first.segments.len() < 2
        || interfaces
            .iter()
            .any(|p| p.segments.iter().any(|s| !s.arguments.is_none()))
    {
        return Error::new_spanned(first, "use a qualified interface such as com::IFoo")
            .into_compile_error()
            .into();
    }
    let mut module = first.clone();
    module.segments.pop();
    module.segments.pop_punct();
    let interfaces = interfaces.iter();
    quote! {
        #input
        impl #module::Implement for #name {
            fn register(builder: &mut #module::Builder<Self>) -> #module::Result<()> {
                #(builder.add::<#interfaces>()?;)*
                Ok(())
            }
        }
    }
    .into()
}

#[proc_macro_attribute]
pub fn wow64_callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    callback::expand(attr, item)
}

#[proc_macro_attribute]
pub fn native_callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    parse_macro_input!(attr as syn::parse::Nothing);
    let mut function = parse_macro_input!(item as ItemFn);
    function
        .block
        .stmts
        .insert(0, syn::parse_quote!(::winelib::thread::require();));
    expand(function).unwrap_or_else(|e| e.into_compile_error().into())
}

#[proc_macro_attribute]
pub fn wow64_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    entry(attr, item, true)
}
#[proc_macro_attribute]
pub fn native_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    entry(attr, item, false)
}

fn entry(attr: TokenStream, item: TokenStream, paired: bool) -> TokenStream {
    parse_macro_input!(attr as syn::parse::Nothing);
    let function = parse_macro_input!(item as ItemFn);
    let sig = &function.sig;
    if sig.ident != "main"
        || !sig.inputs.is_empty()
        || sig.abi.is_some()
        || sig.unsafety.is_some()
        || sig.asyncness.is_some()
        || !sig.generics.params.is_empty()
        || sig.variadic.is_some()
    {
        return Error::new_spanned(sig, "expected #[winelib::main] fn main()")
            .to_compile_error()
            .into();
    }
    let glue = if paired {
        quote! {
            include!(concat!(env!("OUT_DIR"), "/winelib.rs"));
            #[unsafe(no_mangle)]
            pub static __wine_unix_call_wow64_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 3] = {
                unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                    unsafe { ::winelib::wow64::start(data, __WINELIB_TAG, __WINELIB_COUNT, main) }
                }
                [start, ::winelib::wow64::callback, ::winelib::wow64::worker]
            };
        }
    } else {
        quote! {
            #[unsafe(export_name = "main")]
            pub extern "C" fn __winelib_main(_: i32, _: *mut *mut ::core::ffi::c_char) -> i32 {
                unsafe { ::winelib::thread::start_native(main) }
            }
        }
    };
    quote! { #function ::winelib::__marker!(); ::winelib::__allocator!(); #glue }.into()
}

/// Emit a pointer to immutable, NUL-terminated UTF-16 storage.
#[proc_macro]
pub fn w(input: TokenStream) -> TokenStream {
    let literal = parse_macro_input!(input as syn::LitStr);
    if literal.value().contains('\0') {
        return Error::new_spanned(literal, "embedded NUL in wide literal")
            .to_compile_error()
            .into();
    }
    let units: Vec<_> = literal.value().encode_utf16().chain([0]).collect();
    let n = units.len();
    quote!({ static TEXT: [u16; #n] = [#(#units),*]; TEXT.as_ptr() }).into()
}

#[proc_macro]
pub fn abi(input: TokenStream) -> TokenStream {
    let mut record = parse_macro_input!(input as syn::ExprStruct);
    match project(&mut record) {
        Ok(()) => quote!(#record).into(),
        Err(e) => e.into_compile_error().into(),
    }
}

fn project(record: &mut syn::ExprStruct) -> syn::Result<()> {
    let path = &record.path;
    if record.qself.is_some() {
        return Err(Error::new_spanned(path, "expected a named ABI record"));
    }
    for field in &mut record.fields {
        let syn::Member::Named(name) = &field.member else {
            return Err(Error::new_spanned(field, "expected a named ABI field"));
        };
        let text = name.to_string();
        if text.starts_with("__winelib_align_") {
            continue;
        }
        let method = format_ident!("__winelib_abi_{}", text.trim_start_matches("r#"));
        match &mut field.expr {
            syn::Expr::Struct(inner) => project(inner)?,
            syn::Expr::Macro(m) if m.mac.path.is_ident("struct_size") => {
                if !m.mac.tokens.is_empty() {
                    return Err(Error::new_spanned(m, "struct_size! takes no arguments"));
                }
                field.expr = syn::parse_quote!(const {
                    let size = ::core::mem::size_of::<#path>();
                    let field = size as _;
                    assert!(field as usize == size, "record size does not fit field");
                    field
                });
            }
            _ => (),
        }
        let expr = &field.expr;
        field.colon_token = Some(Default::default());
        field.expr = syn::parse_quote!(<#path>::#method(#expr));
    }
    Ok(())
}

#[proc_macro_attribute]
pub fn for_win32(attr: TokenStream, item: TokenStream) -> TokenStream {
    specialize(attr, item, "win32")
}
#[proc_macro_attribute]
pub fn for_win64(attr: TokenStream, item: TokenStream) -> TokenStream {
    specialize(attr, item, "win64")
}

fn specialize(attr: TokenStream, item: TokenStream, selected: &str) -> TokenStream {
    use syn::{punctuated::Punctuated, Ident, Item, Token};
    let labels = parse_macro_input!(attr with Punctuated::<Ident,Token![,]>::parse_terminated);
    let mut seen = std::collections::BTreeSet::new();
    for label in &labels {
        if !(label == "win32" || label == "win64") || !seen.insert(label.to_string()) {
            return Error::new_spanned(label, "unknown or duplicate Windows ABI")
                .to_compile_error()
                .into();
        }
    }
    let Some(label) = labels.iter().find(|l| *l == selected) else {
        return quote!(compile_error!("no requested Windows ABI is available");).into();
    };
    match parse_macro_input!(item as Item) {
        Item::Fn(mut f) => {
            let name = f.sig.ident.clone();
            f.sig.ident = label.clone();
            let vis = std::mem::replace(&mut f.vis, syn::parse_quote!(pub));
            quote!(#vis mod #name {
                #[allow(unused_imports)] use super::*;
                #[allow(unused_imports)] use super::#label as api;
                #f
            })
            .into()
        }
        Item::Mod(m) if m.content.is_some() => {
            let (_, contents) = m.content.unwrap();
            let (vis, name, attrs) = (m.vis, m.ident, m.attrs);
            quote!(#(#attrs)* #vis mod #name {
                #[allow(unused_imports)] use super::*;
                pub mod #label {
                    #[allow(unused_imports)] use super::super::#label as api;
                    #(#contents)*
                }
            })
            .into()
        }
        item => Error::new_spanned(item, "expected a function or inline module")
            .to_compile_error()
            .into(),
    }
}
