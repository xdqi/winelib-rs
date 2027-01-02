//! Experimental native and WoW64 COM projection. Bind only named SDK methods, not guest code addresses.
mod reverse;
mod typed;
mod winmd;
pub use typed::ComReturn;
pub(super) use typed::Contract;
pub(super) type MethodSelection = (String, String, Contract, Option<String>);
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    path::Path,
};
use syn::{parse_quote, Fields, Item, ItemStruct, ReturnType, Type};

#[derive(Clone)]
pub(crate) struct Interface {
    pub header: String,
    pub name: String,
    pub methods: Vec<String>,
    pub sink: bool,
}

#[derive(Default)]
pub(crate) struct Projection {
    pub calls: BTreeMap<String, (String, String)>,
    pub checks: String,
    pub surface: String,
    scalar_outputs: BTreeSet<(String, String)>,
    pub records: BTreeSet<String>,
    handles: BTreeSet<String>,
}

#[derive(Default)]
struct Metadata {
    tables: BTreeMap<String, ItemStruct>,
    // The SDK audit still checks projected names, never their generic signatures.
    #[cfg(test)]
    method_names: BTreeSet<(String, String)>,
    declarations: BTreeMap<String, winmd::Declaration>,
    aliases: BTreeMap<String, Type>,
    records: BTreeSet<String>,
}

impl Metadata {
    // Explicit selection prevents dependency-only bases from receiving private
    // usize placeholders. IUnknown is intrinsic and comes from the sys pass.
    fn load(mut names: BTreeSet<String>, out: &Path) -> Result<Self, String> {
        let mut md = Self::default();
        names.insert("IUnknown".into());
        md.load_identities(names)?;
        if md.declarations.len() == 1 {
            return Ok(md);
        }
        let (_, source) = windows_bindgen::builder()
            .filters(
                md.declarations
                    .keys()
                    .filter(|name| *name != "IUnknown")
                    .map(|name| format!("Windows.Win32.{name}")),
            )
            .output(out.with_extension("com.raw.rs"))
            .write_diff();
        md.collect(&source)?;
        for (name, declaration) in &md.declarations {
            if name != "IUnknown" {
                declaration.verify(md.table(name)?)?;
            }
        }
        Ok(md)
    }

    fn load_identities(&mut self, mut names: BTreeSet<String>) -> Result<(), String> {
        while let Some(name) = names.pop_first() {
            if self.declarations.contains_key(&name) {
                continue;
            }
            if name == "IInspectable" {
                return Err("unsupported COM intrinsic IInspectable".into());
            }
            let declaration = winmd::lookup(&name)?;
            if let Some(base) = &declaration.base {
                names.insert(base.clone());
            } else if name != "IUnknown" {
                return Err(format!("not an IUnknown-based interface: {name}"));
            }
            self.declarations.insert(name, declaration);
        }
        Ok(())
    }

    fn collect(&mut self, source: &str) -> Result<(), String> {
        for item in syn::parse_file(source).map_err(|e| e.to_string())?.items {
            match item {
                #[cfg(test)]
                Item::Impl(i) if i.trait_.is_none() => {
                    let Type::Path(path) = &*i.self_ty else {
                        continue;
                    };
                    let Some(id) = path.path.get_ident() else {
                        continue;
                    };
                    for item in i.items {
                        if let syn::ImplItem::Fn(f) = item {
                            self.method_names
                                .insert((id.to_string(), f.sig.ident.to_string()));
                        }
                    }
                }
                Item::Struct(s) if s.ident.to_string().ends_with("_Vtbl") => {
                    self.tables.insert(s.ident.to_string(), s);
                }
                Item::Struct(s) => {
                    self.records.insert(s.ident.to_string());
                }
                Item::Union(u) => {
                    self.records.insert(u.ident.to_string());
                }
                Item::Type(t) => {
                    self.aliases.insert(t.ident.to_string(), *t.ty);
                }
                _ => (),
            }
        }
        Ok(())
    }

    // Derived tables keep the sys IUnknown prefix rather than nesting it
    // again. Reverse dispatch also handles IUnknown separately.
    fn parent(&self, name: &str) -> Option<String> {
        self.declarations[name]
            .base
            .clone()
            .filter(|b| b != "IUnknown")
    }

    fn table(&self, name: &str) -> Result<&ItemStruct, String> {
        self.tables
            .get(&format!("{name}_Vtbl"))
            .ok_or_else(|| format!("missing vtable for {name}"))
    }

    // windows-bindgen emits a zero placeholder when WinMD has no GUID.
    // Only named raw dispatch can work without an interface identity.
    fn check_identities(&self, selections: &[Interface]) -> Result<(), String> {
        let mut seen = BTreeMap::new();
        for selection in selections {
            let mut current = Some(selection.name.clone());
            while let Some(name) = current {
                let iid = self.declarations[&name].iid;
                if iid == 0 {
                    return Err(format!("missing or zero IID for {name}"));
                }
                if let Some(other) = seen.insert(iid, name.clone()) {
                    if other != name {
                        return Err(format!("conflicting IID for {name} and {other}"));
                    }
                    // An ancestor shared by several selected interfaces.
                    break;
                }
                current = self.declarations[&name].base.clone();
            }
        }
        Ok(())
    }

    // MinGW's C declarations flatten inherited methods. Preserve the existing
    // IUnknown prefix in Rust and place the other methods in the same order.
    fn flattened(&self, name: &str) -> Result<(ItemStruct, Vec<String>), String> {
        let mut chain = Vec::new();
        let mut current = Some(name.to_owned());
        let mut seen = BTreeSet::new();
        while let Some(id) = current {
            if !seen.insert(id.clone()) {
                return Err("cyclic COM inheritance".into());
            }
            let table = self.table(&id)?;
            current = self.parent(&id);
            chain.push((id, table));
        }
        let mut table = self.table(name)?.clone();
        let Fields::Named(fields) = &mut table.fields else {
            return Err("unnamed vtable".into());
        };
        // Track the declaring type of every slot, including the sys prefix.
        // A derived WinMD method can hide a base slot of the same name.
        let mut owners = vec!["IUnknown".to_owned(); self.declarations["IUnknown"].slots.len()];
        if name != "IUnknown" {
            fields.named.clear();
            for (id, ancestor) in chain.into_iter().rev() {
                let mut slots = ancestor.fields.iter();
                let prefix = slots.next().ok_or("empty COM interface")?;
                if fields.named.is_empty() {
                    fields.named.push(prefix.clone());
                }
                for (_, slot) in self.declarations[&id].slots.iter().zip(slots) {
                    owners.push(id.clone());
                    fields.named.push(slot.clone());
                }
            }
        }
        Ok((table, owners))
    }

    fn normalize(
        &self,
        ty: &mut Type,
        projection: &mut Projection,
        depth: usize,
        indirect: bool,
    ) -> Result<(), String> {
        if depth > 32 {
            return Err("recursive COM type".into());
        }
        match ty {
            Type::Ptr(p) => self.normalize(&mut p.elem, projection, depth + 1, true),
            Type::Path(_)
                if *ty == parse_quote!(windows_core::GUID) || *ty == parse_quote!(GUID) =>
            {
                if !indirect {
                    return Err("by-value COM GUID".into());
                }
                *ty = parse_quote!(GUID);
                Ok(())
            }
            Type::Path(_)
                if *ty == parse_quote!(windows_core::HRESULT)
                    || *ty == parse_quote!(HRESULT)
                    || *ty == parse_quote!(windows_core::BOOL) =>
            {
                *ty = parse_quote!(i32);
                Ok(())
            }
            Type::Path(_) if indirect && *ty == parse_quote!(core::ffi::c_void) => Ok(()),
            Type::Path(p) if p.path.get_ident().is_some() => {
                let id = p.path.get_ident().unwrap().to_string();
                if matches!(
                    id.as_str(),
                    "u32" | "i32" | "u16" | "u8" | "usize" | "isize"
                ) {
                    return Ok(());
                }
                // Ask sys for the complete PE record graph, not the ergonomic
                // windows_core fields (which can own host COM pointers).
                if indirect && self.records.contains(&id) {
                    projection.records.insert(id);
                    return Ok(());
                }
                if crate::projection::opaque(&id) && self.aliases.contains_key(&id) {
                    projection.handles.insert(id);
                    return Ok(());
                }
                *ty = self
                    .aliases
                    .get(&id)
                    .ok_or_else(|| format!("unsupported COM type {id}"))?
                    .clone();
                self.normalize(ty, projection, depth + 1, indirect)
            }
            _ => Err("unsupported COM argument".into()),
        }
    }
}

pub(crate) fn extend(
    raw: &mut String,
    filters: &mut BTreeSet<String>,
    selections: &[Interface],
    outputs: Option<&[(String, String)]>,
    options: (&[String], &[MethodSelection]),
    out: &Path,
    paired: Option<crate::Paired>,
) -> Result<Projection, String> {
    let (implementations, typed) = options;
    let mut projection = Projection::default();
    if selections.is_empty() && outputs.is_none() {
        return Ok(projection);
    }
    let original_filters = filters.len();
    let mut projected = selections.to_vec();
    let mut names = BTreeSet::new();
    let mut headers = BTreeSet::new();
    for i in selections {
        if !crate::valid_name(&i.name)
            || !names.insert(i.name.clone())
            || !i.header.strip_suffix(".h").is_some_and(crate::valid_name)
        {
            return Err("invalid COM selection".into());
        }
        if headers.insert(&i.header) {
            writeln!(projection.checks, "#include <{}>", i.header).unwrap();
        }
    }
    let mut plans = typed::Methods::new(typed, outputs.unwrap_or_default())?;
    let mut md = Metadata::load(names, out)?;
    let mut native = syn::File {
        shebang: None,
        attrs: vec![],
        items: vec![],
    };
    let system = syn::parse_file(raw).map_err(|e| e.to_string())?;
    for item in system.items {
        if let Item::Struct(s) = item {
            if s.ident == "IUnknown_Vtbl" {
                md.tables.insert(s.ident.to_string(), s);
            }
        }
    }
    if !md.tables.contains_key("IUnknown_Vtbl") {
        return Err("missing sys IUnknown ABI".into());
    }
    md.declarations["IUnknown"].verify(md.table("IUnknown")?)?;
    if outputs.is_some() {
        md.check_identities(selections)?;
    }
    let mut extra = syn::File {
        shebang: None,
        attrs: vec![],
        items: vec![],
    };
    let mut reverse = BTreeSet::new();
    for i in selections {
        let name = &i.name;
        let (mut vt, owners) = md.flattened(name)?;
        let mut wanted: BTreeSet<_> = i.methods.iter().cloned().collect();
        if wanted.len() != i.methods.len() {
            return Err(format!("duplicate COM method on {name}"));
        }
        // The SDK exposes IUnknown methods by name even on a derived table.
        // Traverse the actual sys prefix, but retain base__ in Rust storage.
        let mut prefix = md.table("IUnknown")?.fields.clone();
        let prefix_len = prefix.len();
        let mut names = BTreeSet::new();
        let mut hidden = BTreeSet::new();
        let methods = vt.fields.iter().skip(usize::from(name != "IUnknown"));
        for slot in prefix.iter().filter(|_| name != "IUnknown").chain(methods) {
            let id = slot.ident.as_ref().ok_or("unnamed COM method")?.to_string();
            if !names.insert(id.clone()) {
                if i.sink || wanted.contains(&id) {
                    return Err(format!("ambiguous COM method {name}.{id}"));
                }
                hidden.insert(id);
            }
        }
        let mut fields = vt.fields.iter_mut();
        if name != "IUnknown" {
            fields.next().ok_or("empty COM interface")?.ty = parse_quote!(IUnknown_Vtbl);
        }
        let inherited = prefix.iter_mut().filter(|_| name != "IUnknown");
        let stride = paired.map_or(4, crate::Paired::ptr_size);
        let mut size = 0;
        for (declaring, field) in owners.iter().zip(inherited.chain(fields)) {
            let id = field
                .ident
                .as_ref()
                .ok_or("unnamed COM method")?
                .to_string();
            let selected = wanted.remove(&id);
            let offset = size;
            size += stride;
            if !field.attrs.is_empty() || !crate::valid_name(&id) {
                return Err(format!("unsupported COM slot {name}.{id}"));
            }
            if !i.sink && !selected {
                // Keep the native layout, not a callable unselected method.
                if paired.is_none() {
                    if hidden.contains(&id) {
                        let mut placeholder = format!("__winelib_slot_{offset}");
                        while !names.insert(placeholder.clone()) {
                            placeholder.push('_');
                        }
                        field.ident = Some(syn::Ident::new(&placeholder, vt.ident.span()));
                    }
                    field.ty = parse_quote!(usize);
                    field.vis = syn::Visibility::Inherited;
                }
                continue;
            }
            let Type::BareFn(f) = &mut field.ty else {
                return Err(format!("unavailable COM signature {name}.{id}"));
            };
            if f.inputs.is_empty()
                || f.inputs[0].ty != parse_quote!(*mut core::ffi::c_void)
                || f.variadic.is_some()
                || f.abi
                    .as_ref()
                    .and_then(|a| a.name.as_ref())
                    .map(|a| a.value())
                    .as_deref()
                    != Some("system")
            {
                return Err("unexpected COM calling convention".into());
            }
            let mut args = Vec::<syn::FnArg>::new();
            for (k, arg) in f.inputs.iter_mut().enumerate() {
                md.normalize(&mut arg.ty, &mut projection, 0, false)?;
                let ty = &arg.ty;
                let ident = syn::Ident::new(&format!("arg{k}"), vt.ident.span());
                args.push(parse_quote!(#ident: #ty));
            }
            let ReturnType::Type(_, ret) = &mut f.output else {
                return Err("unsupported COM return type".into());
            };
            let hresult =
                **ret == parse_quote!(windows_core::HRESULT) || **ret == parse_quote!(HRESULT);
            md.normalize(ret, &mut projection, 0, false)?;
            let ret = ret.clone();
            if let Some((contract, override_output)) = plans.requested(name, &id) {
                if !hresult || (!selected && !implementations.contains(name)) {
                    return Err(format!("typed COM method not available: {name}.{id}"));
                }
                let kind = contract.resolve(&md, declaring, &id, &mut projected)?;
                if kind == ComReturn::Bstr && !matches!(contract, Contract::Legacy(_)) {
                    filters.extend(["SysFreeString".into(), "SysStringLen".into()]);
                    if implementations.contains(name) {
                        filters.insert("SysAllocStringLen".into());
                    }
                }
                let method = typed::Method::parse(
                    &md,
                    if matches!(contract, Contract::Legacy(_)) {
                        selections
                    } else {
                        &projected
                    },
                    declaring,
                    &id,
                    f,
                    kind,
                    override_output,
                )?;
                plans.insert(name, &id, method, selected);
            }
            writeln!(
                projection.checks,
                "_Static_assert(offsetof({name}Vtbl, {id}) == {offset}, \"{name}.{id} slot\");"
            )
            .unwrap();
            if selected {
                let ident = syn::Ident::new(&format!("{name}_{id}"), vt.ident.span());
                if hresult && f.inputs.len() == 2 && f.inputs[1].ty == parse_quote!(*mut u32) {
                    let key = (name.clone(), id.clone());
                    if outputs.is_some_and(|keys| keys.contains(&key)) {
                        typed::Method::parse(
                            &md,
                            selections,
                            declaring,
                            &id,
                            f,
                            ComReturn::U32,
                            false,
                        )?;
                        projection.scalar_outputs.insert(key);
                    }
                }
                let slot = field.ident.as_ref().unwrap();
                let table = &vt.ident;
                if projection
                    .calls
                    .insert(ident.to_string(), (name.clone(), id))
                    .is_some()
                {
                    return Err("duplicate COM method".into());
                }
                if paired.is_some() {
                    // Logical import replaced by a named SDK call before linking.
                    extra.items.push(parse_quote!(windows_link::link!("winelib_com.dll" "system" fn #ident(#(#args),*) -> #ret);));
                } else {
                    let params =
                        (0..args.len()).map(|k| syn::Ident::new(&format!("arg{k}"), ident.span()));
                    let member: syn::Expr = if name != "IUnknown" && offset / stride < prefix_len {
                        parse_quote!((*vt).base__.#slot)
                    } else {
                        parse_quote!((*vt).#slot)
                    };
                    native.items.push(parse_quote! {
                        /// # Safety
                        /// Pass a live interface and uphold the method's Windows contract.
                        #[allow(non_snake_case, clippy::too_many_arguments)]
                        pub unsafe fn #ident(#(#args),*) -> #ret {
                            ::winelib::thread::require_native();
                            unsafe {
                                let vt = *arg0.cast::<*const #table>();
                                (#member)(#(#params),*)
                            }
                        }
                    });
                }
            }
        }
        if !wanted.is_empty() {
            return Err(format!("unknown methods on {name}: {wanted:?}"));
        }
        if i.sink || (paired.is_none() && name != "IUnknown") {
            if name == "IUnknown" {
                return Err("IUnknown already has a vtable".into());
            }
            writeln!(
                projection.checks,
                "_Static_assert(sizeof({name}Vtbl) == {size}, \"{name} size\");"
            )
            .unwrap();
            vt.attrs = vec![parse_quote!(#[repr(C)])];
            reverse.insert(vt.ident.to_string());
            extra.items.push(Item::Struct(vt));
        }
    }
    projection.surface = prettyplease::unparse(&native);
    if filters.len() != original_filters
        || !projection.records.is_empty()
        || !projection.handles.is_empty()
    {
        let mut all = filters.clone();
        all.extend(
            projection
                .records
                .iter()
                .chain(&projection.handles)
                .cloned(),
        );
        *raw = windows_bindgen::builder()
            .sys()
            .filters(all)
            .output(out.with_extension("raw.rs"))
            .write_diff()
            .1;
    }
    // A sys record may also bring in a signature-less copy of a sink.
    let mut file = syn::parse_file(raw).map_err(|e| e.to_string())?;
    file.items
        .retain(|item| !matches!(item, Item::Struct(s) if reverse.contains(&s.ident.to_string())));
    file.items.extend(extra.items);
    if let Some(outputs) = outputs {
        let mut reverse = plans.forward(filters, paired)?;
        reverse.push_str(&reverse::generate(
            &md,
            implementations,
            selections,
            &file.items,
            paired,
            &plans,
        )?);
        // Dependencies need identities only, not another projection or dispatch table.
        if projected.len() != selections.len() {
            md.load_identities(
                projected[selections.len()..]
                    .iter()
                    .map(|i| i.name.clone())
                    .collect(),
            )?;
            md.check_identities(&projected)?;
        }
        projection.owners(&md, &projected, outputs, paired, &reverse)?;
    }
    *raw = prettyplease::unparse(&file);
    Ok(projection)
}

impl Projection {
    fn owners(
        &mut self,
        md: &Metadata,
        selections: &[Interface],
        outputs: &[(String, String)],
        paired: Option<crate::Paired>,
        reverse: &str,
    ) -> Result<(), String> {
        for method in [
            "IUnknown_QueryInterface",
            "IUnknown_AddRef",
            "IUnknown_Release",
        ] {
            if !self.calls.contains_key(method) {
                return Err(format!("COM projection requires {method}"));
            }
        }
        let mut module = String::from("\n#[allow(non_snake_case, dead_code)] pub mod com {\n");
        module.push_str(include_str!("com.rs.in"));
        module.push_str(if paired == Some(crate::Paired::Pe32) {
            "type Slot = ::winelib::Ptr32<c_void>; fn unpack(p: Slot) -> *mut c_void { p.as_ptr() }\n"
        } else {
            "type Slot = *mut c_void; fn unpack(p: Slot) -> *mut c_void { p }\n"
        });
        for i in selections {
            let name = &i.name;
            let iid = md.declarations[name].iid;
            let data1 = (iid >> 96) as u32;
            let data2 = (iid >> 80) as u16;
            let data3 = (iid >> 64) as u16;
            let data4 = (iid as u64).to_be_bytes();
            writeln!(module,"interface!({name}, GUID {{data1:{data1}, data2:{data2}, data3:{data3}, data4:{data4:?}}});").unwrap();
        }
        for key @ (interface, method) in outputs {
            if !self.scalar_outputs.remove(key) {
                return Err(format!(
                    "expected unique selected HRESULT(u32*) method: {interface}.{method}"
                ));
            }
            writeln!(
                module,
                "out_u32!({interface}, {method}, {interface}_{method});"
            )
            .unwrap();
        }
        module.push_str(reverse);
        module.push_str("}\n");
        self.surface.push_str(&module);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owners_validate_unselected_ancestors_and_reject_iid_collisions() {
        let mut md = Metadata::default();
        md.declarations.insert(
            "IDerived".into(),
            winmd::Declaration {
                base: Some("IBase".into()),
                iid: 1,
                slots: vec![],
            },
        );
        md.declarations.insert(
            "IBase".into(),
            winmd::Declaration {
                base: None,
                iid: 0,
                slots: vec![],
            },
        );
        let derived = Interface {
            header: "test.h".into(),
            name: "IDerived".into(),
            methods: vec![],
            sink: false,
        };
        let selections = std::slice::from_ref(&derived);
        for invalid in [0, 1] {
            md.declarations.get_mut("IBase").unwrap().iid = invalid;
            assert!(md
                .check_identities(selections)
                .unwrap_err()
                .contains("IBase"));
        }
        md.declarations.get_mut("IBase").unwrap().iid = 2;
        md.check_identities(selections).unwrap();
    }
}
