//! Small, deliberately restricted WinMD to x86-64 Winelib adapter.
use std::{collections::BTreeSet, fs, path::Path};
use syn::{
    parse::{Parse, ParseStream},
    parse_quote,
    visit_mut::VisitMut,
    Item, LitStr, Signature,
};

struct Import {
    dll: LitStr,
    abi: LitStr,
    sig: Signature,
}
impl Parse for Import {
    fn parse(input: ParseStream) -> syn::Result<Self> {
        let dll = input.parse()?;
        let abi = input.parse()?;
        // No ordinals, renamed imports, varargs, or unrecognized link! grammar.
        let sig: Signature = input.parse()?;
        if !input.is_empty() || sig.variadic.is_some() || sig.abi.is_some() {
            return Err(input.error("unsupported Winelib import"));
        }
        Ok(Self { dll, abi, sig })
    }
}

#[derive(Default)]
struct Abi {
    count: usize,
    errors: Vec<String>,
}
impl VisitMut for Abi {
    fn visit_abi_mut(&mut self, abi: &mut syn::Abi) {
        if abi.name.as_ref().map(LitStr::value).as_deref() != Some("system") {
            self.errors
                .push("only the Windows system convention is supported".into());
            return;
        }
        *abi = parse_quote!(extern "win64");
        self.count += 1;
    }
    fn visit_macro_mut(&mut self, _: &mut syn::Macro) {
        self.errors
            .push("unexpected macro after import lowering".into());
    }
    fn visit_type_bare_fn_mut(&mut self, f: &mut syn::TypeBareFn) {
        if f.abi.is_none() || f.variadic.is_some() {
            self.errors.push("unsupported function pointer".into());
        }
        syn::visit_mut::visit_type_bare_fn_mut(self, f);
    }
}

struct Output {
    code: String,
    libraries: BTreeSet<String>,
    imports: BTreeSet<String>,
    abi_count: usize,
}
fn lower(raw: &str) -> Result<Output, String> {
    let mut file = syn::parse_file(raw).map_err(|e| e.to_string())?;
    let mut libraries = BTreeSet::new();
    let mut imports = BTreeSet::new();
    for item in &mut file.items {
        match item {
            Item::Macro(m) if m.mac.path == syn::parse_quote!(windows_link::link) => {
                let Import { dll, abi, sig } =
                    m.mac.parse_body::<Import>().map_err(|e| e.to_string())?;
                let lib = dll.value().to_ascii_lowercase();
                let name = lib.strip_suffix(".dll").ok_or("not a DLL")?;
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(format!("unsupported library {lib}"));
                }
                libraries.insert(name.to_owned());
                imports.insert(sig.ident.to_string());
                let attrs = &m.attrs;
                *item = parse_quote! { #(#attrs)* unsafe extern #abi { pub #sig; } };
            }
            Item::Type(_) | Item::Const(_) | Item::Struct(_) | Item::Union(_) | Item::Impl(_) => (),
            _ => return Err("unexpected item in raw WinMD output".into()),
        }
    }
    let mut abi = Abi::default();
    abi.visit_file_mut(&mut file);
    if !abi.errors.is_empty() {
        return Err(abi.errors.join("; "));
    }
    let header: Item = parse_quote! {
        #[cfg(not(all(target_os="linux", target_env="gnu", target_arch="x86_64", target_pointer_width="64")))]
        compile_error!("this Winelib proof of concept requires x86_64-unknown-linux-gnu");
    };
    file.items.insert(0, header);
    let code = format!(
        "// @generated from WinMD by winelib-bindgen. Do not edit.\n{}",
        prettyplease::unparse(&file)
    );
    Ok(Output {
        code,
        libraries,
        imports,
        abi_count: abi.count,
    })
}
fn write_changed(path: &Path, content: &str) -> std::io::Result<()> {
    if fs::read_to_string(path).as_deref().ok() != Some(content) {
        fs::write(path, content)?;
    }
    Ok(())
}

/// Generate x86-64 Linux Winelib bindings and winegcc import flags from
/// newline-delimited Win32 function names. Uses the bundled WinMD only.
///
/// `windows-bindgen` may panic on invalid metadata filters or I/O errors.
pub fn generate(list: &Path, out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let symbols = fs::read_to_string(list)?;
    let selected: BTreeSet<_> = symbols
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .collect();
    if selected.is_empty() {
        return Err("no functions requested".into());
    }
    fs::create_dir_all(out)?;
    let (_, raw) = windows_bindgen::builder()
        .sys()
        .filters(selected.iter().copied())
        .output(out.join("raw.rs"))
        .write_diff();
    let result = lower(&raw)?;
    for name in selected {
        if !result.imports.contains(name) {
            return Err(format!("missing {name}").into());
        }
    }
    write_changed(&out.join("winelib.rs"), &result.code)?;
    write_changed(
        &out.join("imports.txt"),
        &result
            .libraries
            .iter()
            .map(|lib| format!("-l{lib}\n"))
            .collect::<String>(),
    )?;
    println!(
        "imports={} abi_sites={} libraries={:?}",
        result.imports.len(),
        result.abi_count,
        result.libraries
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_callback_and_attributes() {
        let got=lower(r#"#[cfg(target_arch="x86_64")] windows_link::link!("KERNEL32.dll" "system" fn Test(f: CB) -> i32);pub type CB=Option<unsafe extern "system" fn(i32) -> i32>;"#).unwrap();
        assert_eq!(got.abi_count, 2);
        assert_eq!(got.libraries.len(), 1);
        assert!(got.libraries.contains("kernel32"));
        assert!(got.code.contains("#[cfg(target_arch = \"x86_64\")]"));
        assert!(!got.code.contains("\"system\""));
    }
    #[test]
    fn unsupported_forms_fail() {
        for bad in [
            r#"windows_link::link!("a.dll" "C" fn F());"#,
            r#"windows_link::link!("a.dll" "system" ordinal(5) fn F());"#,
            r#"windows_link::link!("a.dll" "system" "G" fn F());"#,
            r#"windows_link::link!("a.dll" "system" fn F(x:u32,...));"#,
            r#"pub type CB=unsafe extern "C" fn();"#,
            r#"pub type CB=unsafe fn();"#,
            r#"other::link!("a.dll" "system" fn F());"#,
        ] {
            assert!(lower(bad).is_err(), "{bad}");
        }
    }
}
