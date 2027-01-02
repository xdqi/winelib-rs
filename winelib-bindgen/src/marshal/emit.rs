use super::{Plan, Shape};
use crate::Import;
use std::fmt::Write;
use syn::{FnArg, Item, ReturnType, Type};

#[derive(Default)]
pub(crate) struct Surface {
    pub code: String,
    pub shlwapi: bool,
}

pub(crate) fn generate(plans: &[Plan], raw: &str, pe32: bool) -> Result<Surface, String> {
    if plans.is_empty() {
        return Ok(Surface::default());
    }
    let mut code = String::from("\n#[allow(non_snake_case)] pub mod params {\n");
    let mut shlwapi = false;
    let mut seen = std::collections::BTreeSet::new();
    for item in syn::parse_file(raw).map_err(|e| e.to_string())?.items {
        let Item::Macro(m) = item else { continue };
        if m.mac.path != syn::parse_quote!(windows_link::link) {
            continue;
        }
        let import = m.mac.parse_body::<Import>().map_err(|e| e.to_string())?;
        let Some(plan) = plans.iter().find(|p| import.sig.ident == p.name) else {
            continue;
        };
        if !seen.insert(plan.name)
            || import.abi.value() != "system"
            || import.sig.inputs.len() != plan.args.len()
        {
            return Err(format!(
                "ambiguous or unsupported sys declaration for {}",
                plan.name
            ));
        }
        shlwapi |= import.dll.value().eq_ignore_ascii_case("shlwapi.dll");
        code.push_str(&emit(plan, &import.sig, pe32)?);
    }
    if let Some(plan) = plans.iter().find(|p| !seen.contains(p.name)) {
        return Err(format!("missing sys declaration for {}", plan.name));
    }
    code.push('}');
    Ok(Surface {
        code: prettyplease::unparse(&syn::parse_file(&code).map_err(|e| e.to_string())?),
        shlwapi,
    })
}

// Only scalar and handle positions use the raw signature verbatim. Raw
// pointer aliases are deliberately not exposed through the adapter.
fn value_type(ty: &Type) -> Result<String, String> {
    let Type::Path(p) = ty else {
        return Err("expected sys value type".into());
    };
    let id = p
        .path
        .get_ident()
        .ok_or("expected simple sys type")?
        .to_string();
    Ok(match id.as_str() {
        "u32" | "i32" => id,
        _ => format!("super::{id}"),
    })
}

fn emit(plan: &Plan, sig: &syn::Signature, pe32: bool) -> Result<String, String> {
    let name = plan.name;
    let ReturnType::Type(_, ret) = &sig.output else {
        return Err(format!("missing return type on {name}"));
    };
    let result = value_type(ret)?;
    let mut args = Vec::new();
    let mut lifetimes = Vec::new();
    let mut raw = Vec::new();
    let mut prepare = String::new();
    let mut scopes = Vec::new();
    for (i, arg) in plan.args.iter().enumerate() {
        let x = format!("arg{i}");
        let mut pass = x.clone();
        let ty = match arg.shape {
            Shape::Count => {
                raw.push(x);
                continue;
            }
            Shape::Value | Shape::Handle => {
                let FnArg::Typed(t) = &sig.inputs[i] else {
                    return Err("unexpected receiver".into());
                };
                if arg.optional {
                    pass = format!("{x}.unwrap_or_default()");
                }
                value_type(&t.ty)?
            }
            Shape::Wide => {
                let kind = if arg.optional {
                    "WideParam"
                } else {
                    "WideInput"
                };
                lifetimes.push(format!("'a{i}"));
                scopes.push(format!("{x}.into().__with_ptr(|{x}|"));
                format!("impl Into<super::mem::{kind}<'a{i}>>")
            }
            Shape::ScalarOut | Shape::WideOut(_) | Shape::BytesIn(_) | Shape::BytesOut(_) => {
                let (element, input, count) = match arg.shape {
                    Shape::WideOut(j) => ("u16", false, Some(j)),
                    Shape::BytesIn(j) => ("u8", true, Some(j)),
                    Shape::BytesOut(j) => ("u8", false, Some(j)),
                    _ => ("u32", false, None),
                };
                if let Some(j) = count {
                    let len = if arg.optional {
                        format!("{x}.as_ref().map_or(0, |s| s.len())")
                    } else {
                        format!("{x}.len()")
                    };
                    let empty = if arg.optional {
                        format!("{x}.as_ref().is_some_and(|s| s.is_empty())")
                    } else {
                        format!("{x}.is_empty()")
                    };
                    writeln!(prepare,"if {empty} {{return Err(::winelib::Error::InvalidLayout);}}\nlet arg{j} = core::convert::TryFrom::try_from({len}).map_err(|_| ::winelib::Error::InvalidLayout)?;").unwrap();
                } else if arg.optional {
                    writeln!(prepare, "let {x} = {x}.map(core::slice::from_mut);").unwrap();
                } else {
                    writeln!(prepare, "let {x} = core::slice::from_mut({x});").unwrap();
                }
                if input {
                    if pe32 {
                        scopes.push(format!("::winelib::wow64::__with_bytes({x}, |{x}|"));
                    } else {
                        pass = format!("{x}.as_ptr()");
                    }
                    "&[u8]".to_owned()
                } else {
                    if pe32 {
                        let helper = if arg.optional {
                            "__with_optional_output"
                        } else {
                            "__with_output"
                        };
                        scopes.push(format!("::winelib::wow64::{helper}({x}, |{x}|"));
                    } else if arg.optional {
                        pass = format!("{x}.map_or(core::ptr::null_mut(), |s| s.as_mut_ptr())");
                    } else {
                        pass = format!("{x}.as_mut_ptr()");
                    }
                    if count.is_some() {
                        format!("&mut [{element}]")
                    } else {
                        format!("&mut {element}")
                    }
                }
            }
        };
        let ty = if arg.optional && arg.shape != Shape::Wide {
            format!("Option<{ty}>")
        } else {
            ty
        };
        args.push(format!("{x}: {ty}"));
        raw.push(pass);
    }
    // Each scope returns Result<R>. Unwrap exactly one layer per temporary,
    // outside the call, so earlier allocations live through all later ones.
    let mut expr = format!("unsafe {{ super::{name}({}) }}", raw.join(","));
    if plan.preserve_error() {
        expr = format!("{{ unsafe {{ super::SetLastError(incoming) }}; let value = {expr}; (value, unsafe {{super::GetLastError()}}) }}");
    }
    for scope in scopes.iter().rev() {
        expr = format!("{scope} {expr})");
    }
    expr.push_str(&"?".repeat(scopes.len()));
    let finish = if plan.preserve_error() {
        // Restore the entry value on preflight failure, otherwise the value
        // observed immediately after dispatch, after all temporaries drop.
        format!(
            r#"
            let incoming = unsafe {{ super::GetLastError() }};
            let outcome = (|| -> ::winelib::Result<_> {{ Ok({expr}) }})();
            let error = outcome.as_ref().map_or(incoming, |(_, error)| *error);
            unsafe {{ super::SetLastError(error) }};
            outcome.map(|(value, _)| value)
        "#
        )
    } else {
        format!("Ok({expr})")
    };
    let generic = if lifetimes.is_empty() {
        String::new()
    } else {
        format!("<{}>", lifetimes.join(","))
    };
    Ok(format!("\n/// Returns the Windows result unchanged.\n/// # Safety\n/// Follow the Windows API contract. {}\npub unsafe fn {name}{generic}({}) -> ::winelib::Result<{result}> {{ {prepare} {finish} }}\n",plan.contract,args.join(",")))
}
