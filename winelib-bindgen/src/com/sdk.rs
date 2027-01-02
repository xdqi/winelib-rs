//! Offline projection audit. No SDK headers, target compiler or Wine required.
use super::{
    super::{typed::Method, ComReturn, Contract, Interface as Selection, Metadata, Projection},
    *,
};
use std::{collections::BTreeMap, fs};
use syn::{Expr, Item, Lit};
use windows_metadata::Value;

#[test]
fn resolve_typedefs_without_erasing_semantic_types() {
    for (name, expected) in [
        ("DWORD", Ty::U32),
        ("TfClientId", Ty::U32),
        ("WPARAM", Ty::USize),
        ("LPARAM", Ty::ISize),
        ("LPDWORD", Ty::PtrMut(Box::new(Ty::U32), 1)),
        (
            "PDEBUG_CLIENT",
            Ty::class_named("Windows.Win32", "IDebugClient"),
        ),
    ] {
        assert_eq!(
            resolve(Ty::value_named("Windows.Win32", name), 0),
            Some(expected),
            "{name}"
        );
    }
    for name in ["BOOL", "BSTR", "HRESULT", "GUID"] {
        let ty = Ty::value_named("Windows.Win32", name);
        assert_eq!(resolve(ty.clone(), 0), Some(ty));
    }
}

#[test]
fn positional_checks_preserve_upstream_spelling() {
    let decl = Declaration {
        iid: 0,
        base: Some("IUnknown".into()),
        slots: ["type", "Read", "Read", "get_Size"]
            .map(|name| Slot {
                name,
                arity: 0,
                special: name == "get_Size",
            })
            .into(),
    };
    let mut table: ItemStruct = parse_quote! {
        struct Example_Vtbl {
            pub base__: windows_core::IUnknown_Vtbl,
            r#type: usize,
            Read: usize,
            Read2: usize,
            pub Size: unsafe extern "system" fn(*mut core::ffi::c_void),
        }
    };
    decl.verify(&table).unwrap();
    let syn::Fields::Named(fields) = &mut table.fields else {
        unreachable!()
    };
    fields.named[1].ident = Some(parse_quote!(Other));
    assert!(decl.verify(&table).is_err());
    let syn::Fields::Named(fields) = &mut table.fields else {
        unreachable!()
    };
    fields.named.pop();
    assert!(decl.verify(&table).unwrap_err().contains("count"));
}

// Compare with the independent sys projection's IID_* constants, including
// IUnknown. Do not depend on the private non-sys interface macro format.
fn guid(expr: &Expr) -> u128 {
    fn int(e: &Expr) -> u128 {
        let Expr::Lit(lit) = e else {
            panic!("expected literal")
        };
        let Lit::Int(n) = &lit.lit else {
            panic!("expected integer")
        };
        n.base10_parse().unwrap()
    }
    let Expr::Struct(g) = expr else {
        panic!("expected GUID")
    };
    let mut fields = g.fields.iter().map(|f| &f.expr);
    let id = int(fields.next().unwrap()) << 96
        | int(fields.next().unwrap()) << 80
        | int(fields.next().unwrap()) << 64;
    let Expr::Array(bytes) = fields.next().unwrap() else {
        panic!("expected data4")
    };
    assert_eq!(bytes.elems.len(), 8);
    id | bytes.elems.iter().fold(0, |n, e| n << 8 | int(e))
}

fn declarations() -> BTreeMap<&'static str, Declaration> {
    let mut defs = BTreeMap::new();
    let (mut rows, mut overrides, mut redeclared, mut missing) = (0, 0, 0, 0);
    for (ns, name, def) in index()
        .unwrap()
        .iter()
        .filter(|(_, _, d)| d.category() == TypeCategory::Interface)
    {
        rows += 1;
        assert_eq!(ns, "Windows.Win32");
        assert!(!def.flags().contains(TypeAttributes::WindowsRuntime));
        let decl = lookup(name).unwrap();
        assert!(decl == Declaration::read(def).unwrap());
        missing += usize::from(decl.iid == 0);
        if defs.insert(name, decl).is_some() {
            assert_eq!(name, "IViewObject");
        }
        let mut indices = BTreeSet::new();
        for m in def.methods() {
            let Some(attr) = m.find_attribute("NativeOverrideSlotAttribute") else {
                continue;
            };
            let [(_, Value::U32(pos))] = attr.value()[..] else {
                panic!("bad override on {name}")
            };
            assert!(indices.insert(pos));
            assert!(!m.flags().contains(MethodAttributes::NewSlot));
            let mut inherited = Vec::new();
            let mut parent = lookup(name).unwrap().base;
            while let Some(base) = parent {
                let d = lookup(&base).unwrap();
                inherited.extend(d.slots.into_iter().rev());
                parent = d.base;
            }
            assert_eq!(
                inherited.iter().rev().nth(pos as usize).unwrap().name,
                m.name(),
                "{name}"
            );
        }
        overrides += indices.len();
        redeclared += usize::from(!indices.is_empty());
    }
    assert_eq!(
        (rows, defs.len(), overrides, redeclared, missing),
        (4341, 4340, 1231, 180, 19)
    );
    defs
}

#[test]
#[ignore = "generates and parses both projections of the full Win32 SDK"]
fn full_sdk() {
    let defs = declarations();
    let mut accepted = [[0; 2]; 6];
    use windows_metadata::reader::{File, Index};
    let winrt = Index::new(vec![File::new(windows_default::WINRT.to_vec()).unwrap()]);
    let external: BTreeSet<_> = winrt.iter().map(|(_, name, _)| name).collect();
    let mut non_com = 0;
    let mut inspectable = 0;
    let dir = std::env::temp_dir().join(format!("winelib-sdk-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let (mut com, mut placeholders, mut keywords, mut hidden, mut renamed) = (0, 0, 0, 0, 0);
    // Bound AST memory and keep real dependency-only projections in the audit.
    for batch in defs
        .keys()
        .copied()
        .filter(|n| *n != "IUnknown")
        .collect::<Vec<_>>()
        .chunks(192)
    {
        let mut md = Metadata::default();
        let mut requested = BTreeSet::new();
        for &name in batch {
            let mut current = name;
            while current != "IUnknown" && requested.insert(current) {
                let Some(base) = &defs[current].base else {
                    break;
                };
                current = base;
            }
        }
        requested.remove("IInspectable");
        let (_, rust) = windows_bindgen::builder()
            .filters(requested.iter().map(|name| format!("Windows.Win32.{name}")))
            .output(dir.join("rust.rs"))
            .write_diff();
        md.collect(&rust).unwrap();
        let (_, sys) = windows_bindgen::builder()
            .sys()
            .filters(requested.iter().map(|name| format!("Windows.Win32.{name}")))
            .filter("CoCreateInstance")
            .output(dir.join("sys.rs"))
            .write_diff();
        let mut iids = BTreeMap::new();
        let mut tables = BTreeMap::new();
        for item in syn::parse_file(&sys).unwrap().items {
            match item {
                Item::Const(c) if c.ident.to_string().starts_with("IID_") => {
                    iids.insert(c.ident.to_string()[4..].to_owned(), guid(&c.expr));
                }
                Item::Struct(t) if t.ident.to_string().ends_with("_Vtbl") => {
                    tables.insert(t.ident.to_string(), t);
                }
                _ => (),
            }
        }
        md.tables
            .insert("IUnknown_Vtbl".into(), tables["IUnknown_Vtbl"].clone());
        for (key, table) in &md.tables {
            let name = key.strip_suffix("_Vtbl").unwrap();
            let Some(decl) = defs.get(name) else {
                // WinRT dependency-only tables are not Win32 declarations.
                assert!(
                    !requested.contains(name) && external.contains(name),
                    "unclassified {name}"
                );
                continue;
            };
            decl.verify(table).unwrap();
            let explicit = requested.contains(name) || name == "IUnknown";
            if explicit {
                md.declarations
                    .insert(name.to_owned(), lookup(name).unwrap());
            }
            let mut expected = tables[key].fields.iter();
            if let Some(base) = &decl.base {
                assert_eq!(
                    expected.next().unwrap().ty,
                    syn::parse_str::<Type>(&format!("{base}_Vtbl")).unwrap()
                );
            }
            let fields = table.fields.iter().skip(usize::from(decl.base.is_some()));
            assert_eq!(expected.len(), decl.slots.len());
            for ((field, sys), slot) in fields.zip(expected).zip(&decl.slots) {
                assert_eq!(field.ident, sys.ident, "{name}.{}", slot.name);
                let id = field.ident.as_ref().unwrap().to_string();
                keywords += usize::from(id.starts_with("r#"));
                renamed += usize::from(id != slot.name);
                if !matches!(field.ty, Type::BareFn(_)) {
                    assert!(!explicit, "unexpected placeholder {name}.{id}");
                    assert_eq!(field.ty, parse_quote!(usize));
                    placeholders += 1;
                } else if name != "IUnknown" {
                    assert!(
                        md.method_names.contains(&(name.to_owned(), id.clone())),
                        "missing {name}.{id}"
                    );
                }
            }
        }
        let selected: Vec<_> = md
            .tables
            .keys()
            .filter(|k| defs.contains_key(k.strip_suffix("_Vtbl").unwrap()))
            .map(|key| Selection {
                name: key.strip_suffix("_Vtbl").unwrap().into(),
                methods: vec![],
                header: String::new(),
                sink: false,
            })
            .collect();
        for &name in batch.iter().chain(["IUnknown"].iter()) {
            let mut chain = vec![name];
            while let Some(base) = &defs[chain.last().unwrap()].base {
                assert!(!chain.contains(&base.as_str()));
                chain.push(base);
            }
            if chain.last() != Some(&"IUnknown") {
                // C++ interfaces outside the IUnknown tree have no sys IID constant.
                non_com += 1;
                assert!(!iids.contains_key(name));
                assert!(md.table(name).is_ok());
                continue;
            }
            assert_eq!(
                iids.get(name).copied().unwrap_or_default(),
                defs[name].iid,
                "{name}"
            );
            if name == "IUnknown" {
                continue;
            }
            if chain.contains(&"IInspectable") {
                // Inspectable is a core intrinsic. Audit its sys table, but
                // do not fabricate a non-sys prefix or flatten its children.
                inspectable += 1;
                if name == "IInspectable" {
                    let mut fields = tables["IInspectable_Vtbl"].fields.iter();
                    assert_eq!(fields.next().unwrap().ty, parse_quote!(IUnknown_Vtbl));
                    assert!(fields
                        .map(|f| f.ident.as_ref().unwrap().to_string())
                        .eq(defs[name].slots.iter().map(|slot| slot.name)));
                } else {
                    md.table(name).unwrap();
                }
                continue;
            }
            audit_typed(&md, name, &selected, &mut accepted);
            com += 1;
            let (flat, owners) = md.flattened(name).unwrap();
            let mut names = BTreeSet::new();
            let mut actual = md
                .table("IUnknown")
                .unwrap()
                .fields
                .iter()
                .chain(flat.fields.iter().skip(1));
            let mut owners = owners.iter();
            for owner in chain.into_iter().rev() {
                for f in tables[&format!("{owner}_Vtbl")]
                    .fields
                    .iter()
                    .skip(usize::from(owner != "IUnknown"))
                {
                    assert_eq!(owners.next().unwrap(), owner);
                    assert_eq!(actual.next().unwrap().ident, f.ident);
                    hidden += usize::from(!names.insert(f.ident.as_ref().unwrap()));
                }
            }
            assert!(owners.next().is_none() && actual.next().is_none());
        }
    }
    fs::remove_dir_all(dir).unwrap();
    eprintln!("{com} derived COM interfaces; {placeholders} placeholders, {keywords} raw identifiers, {hidden} hidden slots, {renamed} renamed slots (including dependencies)");
    eprintln!("accepted typed shapes [explicit, inferred]: {accepted:?}");

    assert_eq!((com, non_com, inspectable), (4262, 45, 32));
    assert!(placeholders > 0 && hidden > 0 && renamed > 0 && keywords > 0);
}

// Supply every Win32 interface in the batch
// projection; this measures shape compatibility, not end-to-end selection.
fn audit_typed(md: &Metadata, name: &str, selected: &[Selection], accepted: &mut [[usize; 2]; 6]) {
    use ComReturn::*;
    for field in md.table(name).unwrap().fields.iter().skip(1) {
        let id = field.ident.as_ref().unwrap().to_string();
        let Type::BareFn(mut slot) = field.ty.clone() else {
            continue;
        };
        let syn::ReturnType::Type(_, ret) = &slot.output else {
            continue;
        };
        if **ret != parse_quote!(windows_core::HRESULT) && **ret != parse_quote!(HRESULT) {
            continue;
        }
        let mut projection = Projection::default();
        if slot
            .inputs
            .iter_mut()
            .any(|t| md.normalize(&mut t.ty, &mut projection, 0, false).is_err())
        {
            continue;
        }
        for (count, kind) in
            accepted
                .iter_mut()
                .zip([Status, U32, Bool, Bstr, Interface, InOutBoolU32])
        {
            if Method::parse(md, selected, name, &id, &slot, kind, false).is_ok() {
                // Check every accepted contract, not the historical match count.
                let params = parameters(name, md.table(name).unwrap(), &id).unwrap();
                assert!(params
                    .iter()
                    .all(|p| !p.buffer_or_incomplete && !p.reserved));
                for (index, p) in params.iter().rev().enumerate() {
                    let expected = match (kind, index) {
                        (InOutBoolU32, 1) => ParamDirection::InputOutput,
                        (Status, _) => ParamDirection::Input,
                        (_, 0) => ParamDirection::Output,
                        _ => ParamDirection::Input,
                    };
                    assert!(
                        p.direction == ParamDirection::Unspecified || p.direction == expected,
                        "direction mismatch on {name}.{id} ({kind:?})"
                    );
                }
                let (expected, opposite) = match kind {
                    Interface | Bstr => (Contract::Owned, Contract::StatusOrScalar),
                    _ => (Contract::StatusOrScalar, Contract::Owned),
                };
                assert!(opposite.resolve(md, name, &id, &mut vec![]).is_err());
                let inferred = expected.resolve(md, name, &id, &mut vec![]);
                let unspecified_pointer = params.iter().any(|p| {
                    p.direction == ParamDirection::Unspecified && matches!(p.ty, Ty::PtrMut(..))
                });
                assert_eq!(
                    inferred.ok(),
                    (!unspecified_pointer).then_some(kind),
                    "{name}.{id}"
                );
                count[0] += 1;
                count[1] += usize::from(!unspecified_pointer);
            }
        }
    }
}

#[test]
#[ignore = "scans all Win32 interface method rows"]
fn full_sdk_methods() {
    use windows_metadata::{BufferInfo, BufferSize};
    let mut counts = BTreeMap::<_, usize>::new();
    let index = index().unwrap();
    for (_, _, def) in index
        .iter()
        .filter(|(_, _, d)| d.category() == TypeCategory::Interface)
    {
        for method in def.methods() {
            let sig = method.signature(&[]);
            let rows = method.params_by_sequence(sig.types.len()).unwrap();
            *counts.entry("methods").or_default() += 1;
            if sig.return_type == Ty::value_named("Windows.Win32", "HRESULT") {
                *counts.entry("HRESULT").or_default() += 1;
            }
            for (ty, row) in sig.types.iter().zip(rows.params()) {
                let p = row.unwrap();
                let direction = match p.direction() {
                    ParamDirection::Unspecified => "unspecified",
                    ParamDirection::Input => "in",
                    ParamDirection::Output => "out",
                    ParamDirection::InputOutput => "inout",
                };
                *counts.entry(direction).or_default() += 1;
                *counts.entry("optional").or_default() += usize::from(p.is_optional());
                *counts.entry("retval").or_default() += usize::from(p.is_retval_attribute());
                *counts.entry("incomplete").or_default() +=
                    usize::from(p.has_attribute("IncompleteAttribute"));
                if let Some(attr) = p.find_attribute("BufferAttribute") {
                    let info = BufferInfo::from_values(&attr.value()).unwrap();
                    if let BufferSize::Parameter(i) | BufferSize::Dereference(i) = info.count {
                        assert!(usize::from(i) < sig.types.len());
                    }
                    let kind = match (p.buffer_relationship(), info.count) {
                        (Some(_), _) => "decoded length",
                        (None, BufferSize::Dereference(_)) => "indirect length",
                        (None, BufferSize::Constant(_)) if info.bytes => "constant bytes",
                        _ => panic!("unclassified buffer on {}.{}", def.name(), method.name()),
                    };
                    *counts.entry(kind).or_default() += 1;
                }
                let inner = match ty {
                    Ty::PtrMut(t, _) | Ty::PtrConst(t, _) => t.as_ref(),
                    _ => ty,
                };
                let kind = match inner {
                    Ty::ClassName(n)
                        if index
                            .get(&n.namespace, &n.name)
                            .any(|d| d.category() == TypeCategory::Interface) =>
                    {
                        "interface"
                    }
                    Ty::ValueName(n) if n.name == "BSTR" => "BSTR",
                    Ty::ValueName(n) if n.name == "BOOL" => "BOOL",
                    Ty::ValueName(_)
                        if matches!(
                            resolve(inner.clone(), 0),
                            Some(Ty::U32 | Ty::I32 | Ty::USize | Ty::ISize)
                        ) =>
                    {
                        "scalar alias"
                    }
                    _ => "other",
                };
                *counts.entry(kind).or_default() += 1;
            }
        }
    }
    eprintln!("{counts:?}");
    for (key, n) in [
        ("methods", 25457),
        ("HRESULT", 23192),
        ("in", 24547),
        ("out", 14858),
        ("inout", 893),
        ("unspecified", 4964),
        ("optional", 5468),
        ("retval", 6700),
        ("incomplete", 529),
        ("decoded length", 2005),
        ("indirect length", 82),
        ("constant bytes", 2),
        ("BOOL", 1275),
        ("BSTR", 2878),
        ("interface", 7363),
        ("scalar alias", 13291),
    ] {
        assert_eq!(counts[key], n, "{key}");
    }
}
