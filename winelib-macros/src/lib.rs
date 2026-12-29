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

/// Export a paired WoW64 Unix library. Use `winelib_bindgen::wow64_app()` in
/// build.rs to select the modules available to this function. Return `()`, an
/// `i32` exit code, or `Result` with a debug-printable error.
#[proc_macro_attribute]
pub fn main(attr: TokenStream, item: TokenStream) -> TokenStream {
    let mode = parse_macro_input!(attr as syn::Ident);
    let function = parse_macro_input!(item as ItemFn);
    let sig = &function.sig;
    if mode != "wow64"
        || sig.ident != "main"
        || sig.inputs.len() != 1
        || sig.abi.is_some()
        || sig.unsafety.is_some()
        || sig.asyncness.is_some()
        || !sig.generics.params.is_empty()
    {
        return Error::new_spanned(
            sig,
            "expected #[winelib::main(wow64)] fn main(wine: &winelib::Wow64)",
        )
        .to_compile_error()
        .into();
    }
    quote! {
        #function
        include!(concat!(env!("OUT_DIR"), "/winelib.rs"));

        #[unsafe(no_mangle)]
        pub static __wine_unix_call_wow64_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 2] = {
            unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                unsafe { ::winelib::wow64::start(data, __WINELIB_TAG, __WINELIB_COUNT, main) }
            }
            unsafe extern "C" fn callback(data: *mut ::core::ffi::c_void) -> i32 {
                unsafe { ::winelib::wow64::callback(data, __winelib_dispatch) }
            }
            [start, callback]
        };
    }.into()
}
