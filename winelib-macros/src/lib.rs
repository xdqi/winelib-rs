//! Procedural macros for [winelib](https://docs.rs/winelib/0.5.0/winelib/).
//!
//! Applications should depend on `winelib`, **not** directly on this crate.
//! The runtime re-exports the implementation appropriate for the application,
//! which need not match the architecture of the compiler running these macros.
//!
//! | Application spelling | Purpose |
//! | --- | --- |
//! | `#[winelib::main]` | [Native](native_main), [WoW64](wow64_main), [PE64](pe64_main), [AArch64](aarch64_main), or [dual](dual_main) / [ARM64 dual](dual_arm64_main) entry |
//! | `#[winelib::callback]` | [Native function](native_callback) or [WoW64](wow64_callback) / [PE64](pe64_callback) / [AArch64](aarch64_callback) token |
//! | `#[winelib::for_abi(win32, win64)]` | Select the Windows ABI, not the Rust pointer width |
//! | `#[winelib::implement(...)]` | [Implement generated COM interfaces](implement) |
//! | `winelib::abi!(...)` | [Initialize a projected record](abi!) |
//! | `winelib::w!(...)` | [Encode a wide string literal](w!) |
//!
//! The standalone [`macro@callback`] has no runtime scope check. It is not
//! the application callback selected by `winelib`.
//!
//! The macros themselves are MIT-licensed. The [runtime linking exception](https://github.com/xdqi/winelib-rs/blob/v0.5.0/LICENSE)
//! covers the Wine entry points and callback adapters they emit, not your
//! own function bodies.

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
        #[cfg(not(any(
            all(
                target_os = "linux",
                target_env = "gnu",
                any(
                    all(target_arch = "x86_64", target_pointer_width = "64"),
                    all(target_arch = "x86", target_pointer_width = "32"),
                ),
            ),
            all(
                target_os = "macos",
                target_arch = "x86_64",
                target_pointer_width = "64",
            ),
        )))]
        ::core::compile_error!("Winelib callbacks require x86-64 or i686 GNU/Linux, or x86-64 macOS");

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

/// Declare a WoW64 callback as `#[winelib::callback]`.
///
/// A plain or unsafe Rust function becomes a typed token, not a callable
/// ELF address. Pass the name or `Some(name)` to generated code. The linked
/// PE32 entry can outlive registration; keep state valid until callbacks
/// are unregistered and quiescent. Never unwind across the bridge.
///
/// The DLL must deliver callbacks on a thread running `#[winelib::main]`
/// or a `winelib::thread` job. An arbitrary DLL-created thread lacks the
/// active Winelib scope and stack pair; delivery can terminate the process.
#[proc_macro_attribute]
pub fn wow64_callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    callback::expand(attr, item, callback::CallbackKind::Pe32)
}

/// Declare a paired PE64 (`x86_64` / ARM64EC) callback as `#[winelib::callback]`.
#[proc_macro_attribute]
pub fn pe64_callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    callback::expand(attr, item, callback::CallbackKind::Pe64)
}

/// Declare a paired pure ARM64 PE64 (`aarch64`) callback as `#[winelib::callback]`.
#[proc_macro_attribute]
pub fn aarch64_callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    callback::expand(attr, item, callback::CallbackKind::Aarch64)
}

/// Select the correct PE64 callback table on ARM64 hosts.
#[proc_macro_attribute]
pub fn arm_host_callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = proc_macro2::TokenStream::from(attr);
    let item = proc_macro2::TokenStream::from(item);
    quote! {
        #[cfg_attr(winelib_target="aarch64", ::winelib::aarch64_callback(#args))]
        #[cfg_attr(not(winelib_target="aarch64"), ::winelib::pe64_callback(#args))]
        #item
    }
    .into()
}

/// Declare a native Windows callback as `#[winelib::callback]`.
///
/// Use a non-generic `fn` or `unsafe fn` with the exact Windows signature
/// but no explicit ABI. The macro selects `win64` or realigned `stdcall`.
/// The entry requires a live Wine application scope. Under WoW64 the same
/// attribute produces a token instead of a function pointer.
///
/// Do not unwind or keep borrowed arguments beyond their documented lifetime.
/// A callback may arrive synchronously while its caller is suspended.
#[proc_macro_attribute]
pub fn native_callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    parse_macro_input!(attr as syn::parse::Nothing);
    let mut function = parse_macro_input!(item as ItemFn);
    function
        .block
        .stmts
        .insert(0, syn::parse_quote!(::winelib::thread::require_native();));
    expand(function).unwrap_or_else(|e| e.into_compile_error().into())
}

// Resolve cfgs in the application, not in the proc-macro host or shared rlib.
// Each row selects exactly one attribute before that attribute parses the item.
fn dispatch(attr: TokenStream, item: TokenStream, names: [&str; 6]) -> TokenStream {
    let args = proc_macro2::TokenStream::from(attr);
    let item = proc_macro2::TokenStream::from(item);
    let [native, wow, dual, dual_arm, pe, arm] = names.map(|name| format_ident!("{name}"));
    quote! {
        #[allow(unexpected_cfgs)]
        #[cfg_attr(winelib_target="wow64", ::winelib::__macros::#wow(#args))]
        #[cfg_attr(all(winelib_target="dual", target_arch="aarch64"), ::winelib::__macros::#dual_arm(#args))]
        #[cfg_attr(all(winelib_target="dual", not(target_arch="aarch64")), ::winelib::__macros::#dual(#args))]
        #[cfg_attr(winelib_target="aarch64", ::winelib::__macros::#arm(#args))]
        #[cfg_attr(all(not(any(winelib_target="wow64", winelib_target="dual", winelib_target="aarch64")), any(target_arch="aarch64",target_os="macos")), ::winelib::__macros::#pe(#args))]
        #[cfg_attr(all(not(any(winelib_target="wow64", winelib_target="dual", winelib_target="aarch64", target_arch="aarch64", target_os="macos"))), ::winelib::__macros::#native(#args))]
        #item
    }.into()
}

/// Choose the application entry from the consuming package's ABI.
#[proc_macro_attribute]
pub fn app_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    dispatch(
        attr,
        item,
        [
            "native_main",
            "wow64_main",
            "dual_main",
            "dual_arm64_main",
            "pe64_main",
            "aarch64_main",
        ],
    )
}

/// Specialize only for the ABI(s) enabled by the consuming package.
#[proc_macro_attribute]
pub fn app_for_abi(attr: TokenStream, item: TokenStream) -> TokenStream {
    let args = proc_macro2::TokenStream::from(attr);
    let item = proc_macro2::TokenStream::from(item);
    quote! {
        #[allow(unexpected_cfgs)]
        #[cfg_attr(any(target_arch="x86",winelib_target="wow64"), ::winelib::__macros::for_win32(#args))]
        #[cfg_attr(all(winelib_target="dual",target_arch="aarch64"), ::winelib::__macros::for_dual_arm64(#args))]
        #[cfg_attr(all(winelib_target="dual",not(target_arch="aarch64")), ::winelib::__macros::for_dual(#args))]
        #[cfg_attr(winelib_target="aarch64", ::winelib::__macros::for_aarch64(#args))]
        #[cfg_attr(not(any(target_arch="x86",winelib_target="wow64",winelib_target="dual",winelib_target="aarch64")), ::winelib::__macros::for_win64(#args))]
        #item
    }.into()
}

/// Dispatch single-target callbacks; dual callbacks belong to a specialization.
#[proc_macro_attribute]
pub fn app_callback(attr: TokenStream, item: TokenStream) -> TokenStream {
    dispatch(
        attr,
        item,
        [
            "native_callback",
            "wow64_callback",
            "ambiguous_callback",
            "ambiguous_callback",
            "pe64_callback",
            "aarch64_callback",
        ],
    )
}

#[doc(hidden)]
#[proc_macro_attribute]
pub fn ambiguous_callback(_: TokenStream, _: TokenStream) -> TokenStream {
    quote!(compile_error!("dual callbacks require #[api::callback] inside #[winelib::for_abi(...)]");).into()
}

/// Enter an ELF64 Rust application through its generated PE32 bridge.
///
/// Use `#[winelib::main] fn main()` in the final application. Generate the
/// modules with `winelib_bindgen::wow64_app()` in `build.rs`; the attribute
/// includes them and installs the matching entry table. Return `()`, `i32`
/// or a `Result` of either with a debuggable error. An error prints a diagnostic
/// and exits with code 1. Packaging uses `panic=abort`; use `?` for failures.
#[proc_macro_attribute]
pub fn wow64_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    entry(attr, item, EntryKind::Wow64)
}
/// Export a parameterless Rust `main` for the native Wine startup code.
///
/// Use `#[winelib::main]` once in the final library, not in a Rust binary.
/// Return `()` for success, `i32` for an explicit exit code, or a `Result`
/// of either with a debuggable error. An error prints a diagnostic and exits
/// with code 1. Finish outstanding Windows work before returning. In WoW64
/// the same attribute includes modules generated by `wow64_app()` instead.
#[proc_macro_attribute]
pub fn native_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    entry(attr, item, EntryKind::Native)
}
/// Export a dual-target entry point (`fn main() -> winelib::Launch`) for
/// `WINELIB_TARGET=dual` on Linux x86-64 (native Win64 + WoW64) or macOS
/// x86-64 (PE64 + PE32 bridges).
#[proc_macro_attribute]
pub fn dual_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    entry(attr, item, EntryKind::Dual)
}
/// Enter a paired PE64 (`x86_64` / ARM64EC) Rust application through its generated PE64 bridge.
///
/// Use `#[winelib::main] fn main()` in the final application. Generate the
/// bindings with `winelib_bindgen::app().write()` (included automatically) or
/// `winelib_bindgen::builder().write()` (include `bindings.rs` in your own
/// module); the attribute installs the matching PE64 entry table. Return `()`,
/// `i32` or a `Result` of either with a debuggable error.
#[proc_macro_attribute]
pub fn pe64_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    entry(attr, item, EntryKind::Pe64)
}

/// Enter a paired pure ARM64 (`aarch64`) Rust application through its generated PE64 bridge.
#[proc_macro_attribute]
pub fn aarch64_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    entry(attr, item, EntryKind::Aarch64)
}

/// Export a 3-way Linux ARM64 dual-target entry point (`fn main() -> winelib::Launch`)
/// for `WINELIB_TARGET=dual` on `aarch64-unknown-linux-gnu`.
#[proc_macro_attribute]
pub fn dual_arm64_main(attr: TokenStream, item: TokenStream) -> TokenStream {
    entry(attr, item, EntryKind::DualArm64)
}

#[derive(Clone, Copy)]
enum EntryKind {
    Native,
    Wow64,
    Dual,
    DualArm64,
    Pe64,
    Aarch64,
}

fn entry(attr: TokenStream, item: TokenStream, kind: EntryKind) -> TokenStream {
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
    let harness = match kind {
        EntryKind::Dual | EntryKind::DualArm64 => quote! {
            fn __winelib_entry() -> ::winelib::Launch { ::winelib::testing::launch() }
        },
        _ => quote! { fn __winelib_entry() -> i32 { ::winelib::testing::run() } },
    };
    let install = quote! {
        // SAFETY: only the generated final application entry installs its immutable policy.
        if !unsafe { ::winelib::__set_memory(option_env!("WINELIB_APP_MEMORY").unwrap_or("native")) } { return 1; }
    };
    let glue = match kind {
        EntryKind::Wow64 => quote! {
            include!(concat!(env!("OUT_DIR"), "/winelib.rs"));
            #[cfg(any(not(test), winelib_test))]
            #[unsafe(no_mangle)]
            pub static __wine_unix_call_wow64_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 3] = {
                unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                #install
                    unsafe { ::winelib::wow64::start(data, __WINELIB_TAG, __WINELIB_COUNT, __winelib_entry) }
                }
                [start, ::winelib::wow64::callback, ::winelib::wow64::worker]
            };
        },
        EntryKind::Native => quote! {
            #[allow(unexpected_cfgs)]
            #[cfg(winelib_app)]
            include!(concat!(env!("OUT_DIR"), "/winelib.rs"));
            #[cfg(any(not(test), winelib_test))]
            #[unsafe(export_name = "main")]
            pub extern "C" fn __winelib_main(_: i32, _: *mut *mut ::core::ffi::c_char) -> i32 {
                #install
                unsafe { ::winelib::thread::start_native(__winelib_entry) }
            }
        },
        EntryKind::Dual => quote! {
            include!(concat!(env!("OUT_DIR"), "/winelib.rs"));
            #[cfg(any(not(test), winelib_test))]
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn winelib_dual_select(code_out: *mut i32) -> i32 {
                #install
                unsafe { ::winelib::dual::select(__winelib_entry, code_out) }
            }
            #[cfg(all(any(not(test), winelib_test), not(target_os = "macos")))]
            #[unsafe(export_name = "main")]
            pub extern "C" fn __winelib_main(_: i32, _: *mut *mut ::core::ffi::c_char) -> i32 {
                #install
                unsafe { ::winelib::dual::start_native(__winelib_entry) }
            }
            #[cfg(all(any(not(test), winelib_test), target_os = "macos"))]
            #[unsafe(no_mangle)]
            pub static __wine_unix_call_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 3] = {
                unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                #install
                    unsafe {
                        ::winelib::dual::start_pe64(
                            data,
                            __WINELIB_WIN64_TAG,
                            __WINELIB_WIN64_COUNT,
                            __winelib_entry,
                        )
                    }
                }
                [start, ::winelib::wow64::callback, ::winelib::wow64::worker]
            };
            #[cfg(any(not(test), winelib_test))]
            #[unsafe(no_mangle)]
            pub static __wine_unix_call_wow64_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 3] = {
                unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                #install
                    unsafe { ::winelib::dual::start_wow64(data, __WINELIB_TAG, __WINELIB_COUNT, __winelib_entry) }
                }
                [start, ::winelib::wow64::callback, ::winelib::wow64::worker]
            };
        },
        EntryKind::DualArm64 => quote! {
            include!(concat!(env!("OUT_DIR"), "/winelib.rs"));
            #[cfg(any(not(test), winelib_test))]
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn winelib_dual_select(code_out: *mut i32) -> i32 {
                #install
                unsafe { ::winelib::dual::select(__winelib_entry, code_out) }
            }
            #[cfg(any(not(test), winelib_test))]
            #[unsafe(no_mangle)]
            pub static __wine_unix_call_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 3] = {
                unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                #install
                    unsafe {
                        ::winelib::dual::start_pe64(
                            data,
                            __WINELIB_WIN64_TAG,
                            __WINELIB_WIN64_COUNT,
                            __WINELIB_AARCH64_TAG,
                            __WINELIB_AARCH64_COUNT,
                            __winelib_entry,
                        )
                    }
                }
                [start, ::winelib::wow64::callback, ::winelib::wow64::worker]
            };
            #[cfg(any(not(test), winelib_test))]
            #[unsafe(no_mangle)]
            pub static __wine_unix_call_wow64_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 3] = {
                unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                #install
                    unsafe { ::winelib::dual::start_wow64(data, __WINELIB_TAG, __WINELIB_COUNT, __winelib_entry) }
                }
                [start, ::winelib::wow64::callback, ::winelib::wow64::worker]
            };
        },
        EntryKind::Pe64 => quote! {
            #[allow(unexpected_cfgs)]
            #[cfg(not(winelib_pe64))]
            ::core::compile_error!("paired PE64 target requires winelib-bindgen bindings (builder().write() or app().write())");
            #[allow(unexpected_cfgs)]
            #[cfg(winelib_app)]
            include!(concat!(env!("OUT_DIR"), "/winelib.rs"));
            #[allow(unexpected_cfgs)]
            #[cfg(winelib_pe64)]
            include!(concat!(env!("OUT_DIR"), "/winelib_pe64.rs"));
            #[allow(unexpected_cfgs)]
            #[cfg(all(any(not(test), winelib_test), winelib_pe64))]
            #[unsafe(no_mangle)]
            pub static __wine_unix_call_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 3] = {
                unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                #install
                    unsafe { ::winelib::wow64::start_pe64(data, __WINELIB_TAG, __WINELIB_COUNT, __winelib_entry) }
                }
                [start, ::winelib::wow64::callback, ::winelib::wow64::worker]
            };
        },
        EntryKind::Aarch64 => quote! {
            #[allow(unexpected_cfgs)]
            #[cfg(not(winelib_pe64))]
            ::core::compile_error!("paired aarch64 target requires winelib-bindgen bindings (builder().write() or app().write())");
            #[allow(unexpected_cfgs)]
            #[cfg(winelib_app)]
            include!(concat!(env!("OUT_DIR"), "/winelib.rs"));
            #[allow(unexpected_cfgs)]
            #[cfg(winelib_pe64)]
            include!(concat!(env!("OUT_DIR"), "/winelib_pe64.rs"));
            #[allow(unexpected_cfgs)]
            #[cfg(all(any(not(test), winelib_test), winelib_pe64))]
            #[unsafe(no_mangle)]
            pub static __wine_unix_call_funcs: [unsafe extern "C" fn(*mut ::core::ffi::c_void) -> i32; 3] = {
                unsafe extern "C" fn start(data: *mut ::core::ffi::c_void) -> i32 {
                #install
                    unsafe { ::winelib::wow64::start_aarch64(data, __WINELIB_TAG, __WINELIB_COUNT, __winelib_entry) }
                }
                [start, ::winelib::wow64::callback, ::winelib::wow64::worker]
            };
        },
    };
    quote! {
        #[cfg_attr(winelib_test, allow(dead_code))]
        #function
        #[cfg(not(test))]
        use self::main as __winelib_entry;
        #[cfg(winelib_test)]
        #harness
        #[cfg(winelib_test)]
        #[unsafe(no_mangle)]
        pub static __winelib_test_entry: u8 = 1;
        ::winelib::__marker!(); ::winelib::__allocator!(); #glue
    }
    .into()
}

/// Run a zero-argument unit test on the Wine startup thread with `cargo winelib test`.
/// Put `#[ignore]` after this attribute to skip a test by default.
#[proc_macro_attribute]
pub fn test(attr: TokenStream, item: TokenStream) -> TokenStream {
    parse_macro_input!(attr as syn::parse::Nothing);
    let mut function = parse_macro_input!(item as ItemFn);
    let sig = &function.sig;
    if !sig.inputs.is_empty()
        || sig.asyncness.is_some()
        || sig.unsafety.is_some()
        || !sig.generics.params.is_empty()
        || sig.abi.is_some()
    {
        return Error::new_spanned(sig, "expected a safe synchronous fn without arguments")
            .to_compile_error()
            .into();
    }
    let name = &sig.ident;
    if let Some(attr) = function
        .attrs
        .iter()
        .find(|a| a.path().is_ident("should_panic"))
    {
        return Error::new_spanned(attr, "#[should_panic] is not supported by the Wine runner")
            .to_compile_error()
            .into();
    }
    let ignored = function.attrs.iter().any(|a| a.path().is_ident("ignore"));
    function.attrs.retain(|a| !a.path().is_ident("ignore"));
    quote! {
        #[cfg(winelib_test)]
        #function
        #[cfg(winelib_test)]
        const _: () = {
            extern "C" fn register() {
                static CASE: ::winelib::testing::Case = ::winelib::testing::Case::new(
                    concat!(module_path!(), "::", stringify!(#name)), #ignored,
                    || ::winelib::MainResult::exit_code(self::#name()),
                );
                CASE.register();
            }
            #[used]
            #[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
            #[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
            static REGISTER: extern "C" fn() = register;
        };
    }
    .into()
}

/// Emit a pointer to immutable, NUL-terminated UTF-16 storage.
///
/// An embedded NUL is a compile error. Static storage is not necessarily
/// accessible to PE32; use the binding's `mem::wstr` in mixed mode.
///
/// ```
/// # use winelib_macros as winelib;
/// let text: *const u16 = winelib::w!("Wine");
/// // SAFETY: four ASCII characters plus the guaranteed terminator.
/// assert_eq!(unsafe { *text.add(4) }, 0);
/// ```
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

/// Initialize a generated ABI record, converting each named field to its
/// projected storage type. `struct_size!()` is the padded size of the nearest
/// enclosing record. Directly nested record literals are converted too.
///
/// For example, select `WNDCLASSEXW` and `RegisterClassExW` in the
/// `windows` binding, then prepare part of the record in the application:
///
/// ```rust,ignore
/// let name = windows::mem::wstr("ImeHostWindow")?;
/// let info = winelib::abi!(windows::WNDCLASSEXW {
///     cbSize: struct_size!(),
///     lpszClassName: name.as_ptr(),
///     ..Default::default()
/// });
/// ```
///
/// The macro does not copy pointees. Keep `name` alive while borrowed.
/// An unrepresentable PE32 conversion aborts; preflight fallible inputs first.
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

/// Select the `win32` specialization of `#[winelib::for_abi(win32, win64, aarch64)]`.
///
/// On i386 and WoW64 the selected sibling module is available as `api`.
/// A function `make` becomes `make::win32()`; an inline or `#[path = "..."]`
/// module `m` becomes `m::win32`. Omitting the active ABI is a compile error.
#[proc_macro_attribute]
pub fn for_win32(attr: TokenStream, item: TokenStream) -> TokenStream {
    specialize(attr, item, &["win32"])
}
/// Select the `win64` specialization of `#[winelib::for_abi(win32, win64, aarch64)]`.
///
/// On `x86_64` (native or ARM64EC/macOS PE64) the selected sibling module is
/// available as `api`. A function `make` becomes `make::win64()`; an inline or
/// `#[path = "..."]` module `m` becomes `m::win64`.
#[proc_macro_attribute]
pub fn for_win64(attr: TokenStream, item: TokenStream) -> TokenStream {
    specialize(attr, item, &["win64"])
}
/// Select the `aarch64` specialization of `#[winelib::for_abi(win32, win64, aarch64)]`.
///
/// On pure Linux ARM64 (`--target aarch64`) the selected sibling module is
/// available as `api`.
#[proc_macro_attribute]
pub fn for_aarch64(attr: TokenStream, item: TokenStream) -> TokenStream {
    specialize(attr, item, &["aarch64"])
}
/// Emit all requested specializations among `win32` and `win64` of
/// `#[winelib::for_abi(...)]` for x86-64 `WINELIB_TARGET=dual`.
#[proc_macro_attribute]
pub fn for_dual(attr: TokenStream, item: TokenStream) -> TokenStream {
    specialize(attr, item, &["win32", "win64"])
}
/// Emit all requested specializations among `win32`, `win64` and `aarch64` of
/// `#[winelib::for_abi(...)]` for Linux ARM64 `WINELIB_TARGET=dual`.
#[proc_macro_attribute]
pub fn for_dual_arm64(attr: TokenStream, item: TokenStream) -> TokenStream {
    specialize(attr, item, &["win32", "win64", "aarch64"])
}

fn extract_path_attr(
    ident: &syn::Ident,
    attrs: Vec<syn::Attribute>,
) -> syn::Result<(syn::LitStr, Vec<syn::Attribute>)> {
    let mut path = None;
    let mut rest = Vec::with_capacity(attrs.len());
    for attr in attrs {
        if attr.path().is_ident("path") {
            let nv = attr.meta.require_name_value()?;
            let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(lit),
                ..
            }) = &nv.value
            else {
                return Err(Error::new_spanned(
                    &nv.value,
                    "expected a string literal in #[path = \"...\"]",
                ));
            };
            if path.replace(lit.clone()).is_some() {
                return Err(Error::new_spanned(attr, "duplicate #[path] attribute"));
            }
        } else {
            rest.push(attr);
        }
    }
    let Some(path) = path else {
        return Err(Error::new_spanned(
            ident,
            "out-of-line #[winelib::for_abi] modules require an explicit #[path = \"...\"] attribute",
        ));
    };
    Ok((path, rest))
}

fn specialize(attr: TokenStream, item: TokenStream, available: &[&str]) -> TokenStream {
    use syn::{punctuated::Punctuated, Ident, Item, Token};
    let labels = parse_macro_input!(attr with Punctuated::<Ident,Token![,]>::parse_terminated);
    let mut seen = std::collections::BTreeSet::new();
    for label in &labels {
        if !(label == "win32" || label == "win64" || label == "aarch64")
            || !seen.insert(label.to_string())
        {
            return Error::new_spanned(label, "unknown or duplicate Windows ABI")
                .to_compile_error()
                .into();
        }
    }
    let chosen: Vec<&Ident> = labels
        .iter()
        .filter(|label| available.iter().any(|allowed| *label == allowed))
        .collect();
    if chosen.is_empty() {
        return quote!(compile_error!("no requested Windows ABI is available");).into();
    }
    match parse_macro_input!(item as Item) {
        Item::Fn(mut f) => {
            let name = f.sig.ident.clone();
            let vis = std::mem::replace(&mut f.vis, syn::parse_quote!(pub));
            if let [label] = chosen.as_slice() {
                f.sig.ident = (*label).clone();
                quote!(#vis mod #name {
                    #[allow(unused_imports)] use super::*;
                    #[allow(unused_imports)] use super::#label as api;
                    #f
                })
                .into()
            } else {
                let mods = chosen.iter().map(|label| {
                    let mut func = f.clone();
                    func.sig.ident = (*label).clone();
                    let inner = format_ident!("__winelib_{label}");
                    quote! {
                        mod #inner {
                            #[allow(unused_imports)] use super::*;
                            #[allow(unused_imports)] use super::super::#label as api;
                            #func
                        }
                        pub use #inner::#label;
                    }
                });
                quote!(#vis mod #name {
                    #[allow(unused_imports)] use super::*;
                    #(#mods)*
                })
                .into()
            }
        }
        Item::Mod(m) if m.content.is_some() => {
            let (_, contents) = m.content.unwrap();
            let (vis, name, attrs) = (m.vis, m.ident, m.attrs);
            let mods = chosen.iter().map(|label| {
                quote! {
                    pub mod #label {
                        #[allow(unused_imports)] use super::super::#label as api;
                        #(#contents)*
                    }
                }
            });
            quote!(#(#attrs)* #vis mod #name {
                #[allow(unused_imports)] use super::*;
                #(#mods)*
            })
            .into()
        }
        Item::Mod(m) => {
            let (vis, name) = (m.vis, m.ident);
            let (path_lit, other_attrs) = match extract_path_attr(&name, m.attrs) {
                Ok(pair) => pair,
                Err(err) => return err.to_compile_error().into(),
            };
            let mods = chosen.iter().map(|label| {
                quote! {
                    #[path = "."]
                    pub mod #label {
                        #[allow(unused_imports)] use super::super::#label as api;
                        #[path = #path_lit]
                        mod __winelib_imp;
                        #[allow(unused_imports)]
                        pub use __winelib_imp::*;
                    }
                }
            });
            quote!(#(#other_attrs)* #[allow(clippy::duplicate_mod)] #[path = "."] #vis mod #name {
                #(#mods)*
            })
            .into()
        }
        item => Error::new_spanned(item, "expected a function or module")
            .to_compile_error()
            .into(),
    }
}
