//! Project our in-memory WinMD with the same sys generator as system APIs.
use super::*;
use crate::Import;
use metadata::{ALIAS, EXPORTS, MODULE, NULLABLE, TYPES};
use std::path::Path;
use windows_metadata::{reader, HasAttributes, Value};

// sys assumes every function pointer is nullable. Our WinMD uses a distinct
// transparent typedef for each nullable delegate, even in nested positions.
struct RestoreCallbacks;
impl VisitMut for RestoreCallbacks {
    fn visit_type_mut(&mut self, ty: &mut Type) {
        if let Some(Type::BareFn(f)) = option_inner(ty) {
            *ty = Type::BareFn(f.clone());
        }
        if let Type::Path(p) = ty {
            if let Some(id) = p.path.get_ident() {
                if let Some(alias) = id.to_string().strip_prefix(NULLABLE) {
                    let callback = ident(alias).expect("validated callback name");
                    *ty = parse_quote!(Option<#callback>);
                    return;
                }
            }
        }
        syn::visit_mut::visit_type_mut(self, ty);
    }
}

impl Metadata {
    pub(crate) fn project(
        &self,
        raw_path: &Path,
        selected: &BTreeSet<String>,
        optional: &BTreeSet<String>,
    ) -> Result<Contract, String> {
        let file = reader::File::new(self.bytes.clone()).ok_or("invalid generated WinMD")?;
        let index = reader::Index::new(vec![file]);
        for name in selected.iter().chain(optional) {
            if index.get_item(EXPORTS, name).next().is_none()
                || (!selected.is_empty() && !selected.contains(name))
            {
                return Err(format!("unknown or unselected export {name}"));
            }
        }
        // Keep all public types available, but only project selected methods.
        let mut filters = BTreeSet::new();
        for (name, _) in index.namespace_items(TYPES) {
            filters.insert(format!("{TYPES}.{name}"));
        }
        for (name, _) in index.namespace_items(EXPORTS) {
            if selected.is_empty() || selected.contains(name) {
                filters.insert(format!("{EXPORTS}.{name}"));
            }
        }
        if filters.is_empty() {
            return Err("empty Rust ABI".into());
        }
        let (_, raw) = windows_bindgen::builder()
            .sys()
            .input_bytes(&self.bytes)
            .filters(&filters)
            .output(raw_path)
            .write_diff();
        let mut types = syn::parse_file(&raw).map_err(|e| e.to_string())?;
        let mut exports = BTreeMap::new();
        for mut item in std::mem::take(&mut types.items) {
            let name = match &mut item {
                Item::Macro(m) if m.mac.path == parse_quote!(windows_link::link) => {
                    let import = m.mac.parse_body::<Import>().map_err(|e| e.to_string())?;
                    let symbol = import.sig.ident.to_string();
                    if import.dll.value() != MODULE
                        || import.abi.value() != "system"
                        || import.renamed.is_some()
                    {
                        return Err(format!("unexpected WinMD import {symbol}"));
                    }
                    let Some(reader::Item::Fn(method)) = index.get_item(EXPORTS, &symbol).next()
                    else {
                        return Err(format!("unknown WinMD export {symbol}"));
                    };
                    let attr = method.find_attribute(ALIAS).ok_or("missing Rust alias")?;
                    let [(_, Value::Utf8(name))] = &attr.value()[..] else {
                        return Err("bad Rust alias".into());
                    };
                    exports.insert(symbol.clone(), ident(name)?);
                    filters.remove(&format!("{EXPORTS}.{symbol}"));
                    continue;
                }
                Item::Type(t) => {
                    let name = t.ident.to_string();
                    if self.derives.contains_key(&name) {
                        return Err(format!("WinMD projected record {name} as a typedef"));
                    }
                    name
                }
                Item::Struct(_) | Item::Union(_) => {
                    let (name, attributes) = match &mut item {
                        Item::Struct(s) => (s.ident.to_string(), &mut s.attrs),
                        Item::Union(u) => (u.ident.to_string(), &mut u.attrs),
                        _ => unreachable!(),
                    };
                    let attrs = self
                        .derives
                        .get(&name)
                        .ok_or_else(|| format!("unexpected WinMD record {name}"))?;
                    attributes.retain(|a| a.path().is_ident("repr"));
                    attributes.extend(attrs.iter().cloned());
                    name
                }
                // Only retain the declaration's derives. In particular, sys's
                // zeroed Default would be unsound for non-null function fields.
                Item::Impl(_) => continue,
                _ => return Err("unexpected item in Rust ABI projection".into()),
            };
            filters.remove(&format!("{TYPES}.{name}"));
            if !name.starts_with(NULLABLE) {
                RestoreCallbacks.visit_item_mut(&mut item);
                types.items.push(item);
            }
        }
        if !filters.is_empty() {
            return Err(format!("missing WinMD declarations: {filters:?}"));
        }
        Ok(Contract { types, exports })
    }
}
