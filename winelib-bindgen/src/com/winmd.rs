//! WinMD owns identity, slot order and method semantics. windows-bindgen owns Rust spelling and ABI types.
use std::{collections::BTreeSet, sync::OnceLock};
use syn::{parse_quote, ItemStruct, Type};
use windows_metadata::{
    reader::{File, Index, ParamDirection, TypeCategory, TypeDef},
    HasAttributes, MethodAttributes, Type as Ty, TypeAttributes, Value,
};

fn index() -> Result<&'static Index, String> {
    static INDEX: OnceLock<Option<Index>> = OnceLock::new();
    INDEX
        .get_or_init(|| {
            Some(Index::new(vec![File::new(
                windows_default::WIN32.to_vec(),
            )?]))
        })
        .as_ref()
        .ok_or_else(|| "invalid Win32 metadata".into())
}

#[derive(PartialEq)]
pub(super) struct Declaration {
    pub iid: u128,
    pub base: Option<String>,
    pub slots: Vec<Slot>,
}

#[derive(PartialEq)]
pub(super) struct Slot {
    name: &'static str,
    arity: usize,
    special: bool,
}

fn interfaces(name: &str) -> Result<impl Iterator<Item = TypeDef<'static>> + '_, String> {
    Ok(index()?.get("Windows.Win32", name).filter(|def| {
        def.category() == TypeCategory::Interface
            && !def.flags().contains(TypeAttributes::WindowsRuntime)
    }))
}

#[derive(PartialEq)]
pub(super) struct Parameter {
    pub ty: Ty,
    pub direction: ParamDirection,
    pub optional: bool,
    pub reserved: bool,
    pub buffer_or_incomplete: bool,
}

// Match the verified declaring table by position, not the SDK spelling: the
// projection renames accessors and overloads. Never choose a host architecture.
pub(super) fn parameters(name: &str, table: &ItemStruct, id: &str) -> Option<Vec<Parameter>> {
    // IUnknown is sys-only and has no base prefix or typed surface.
    if name == "IUnknown" {
        return None;
    }
    let position = table
        .fields
        .iter()
        .skip(1)
        .position(|f| f.ident.as_ref().is_some_and(|i| i == id))?;
    let mut result = None;
    for def in interfaces(name).ok()? {
        let method = def
            .methods()
            .filter(|m| !m.has_attribute("NativeOverrideSlotAttribute"))
            .nth(position)?;
        let sig = method.signature(&[]);
        if sig.return_type != Ty::value_named("Windows.Win32", "HRESULT") {
            return None;
        }
        let rows = method.params_by_sequence(sig.types.len()).ok()?;
        let params = sig
            .types
            .into_iter()
            .zip(rows.params())
            .map(|(ty, p)| {
                let p = (*p)?;
                Some(Parameter {
                    ty: resolve(ty, 0)?,
                    direction: p.direction(),
                    optional: p.is_optional(),
                    reserved: p.is_reserved(),
                    buffer_or_incomplete: p.has_attribute("BufferAttribute")
                        || p.has_attribute("IncompleteAttribute"),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        if result.as_ref().is_some_and(|prior| *prior != params) {
            return None;
        }
        result = Some(params);
    }
    result
}

// Resolve native aliases and unscoped enum aliases only. A one-field record
// or a handle with the same storage is not evidence of scalar semantics.
fn resolve(ty: Ty, depth: usize) -> Option<Ty> {
    if depth > 32 {
        return None;
    }
    if let Ty::PtrMut(inner, pointers) = ty {
        return Some(Ty::PtrMut(Box::new(resolve(*inner, depth + 1)?), pointers));
    }
    let Ty::ValueName(n) = &ty else {
        return Some(ty);
    };
    if n.namespace != "Windows.Win32"
        || !n.generics.is_empty()
        || matches!(n.name.as_str(), "BOOL" | "HRESULT" | "BSTR")
    {
        return Some(ty);
    }
    let mut defs = index().ok()?.get(&n.namespace, &n.name);
    let d = defs.next()?;
    if defs.next().is_some() {
        return None;
    }
    if d.has_attribute("NativeTypedefAttribute")
        || (d.category() == TypeCategory::Enum && !d.has_attribute("ScopedEnumAttribute"))
    {
        return resolve(d.underlying_type()?, depth + 1);
    }
    Some(ty)
}

pub(super) fn lookup(name: &str) -> Result<Declaration, String> {
    let mut defs = interfaces(name)?;
    let first = Declaration::read(
        defs.next()
            .ok_or_else(|| format!("missing COM metadata for {name}"))?,
    )?;
    // IViewObject has separate x86 and x64/ARM64 rows. Leave ABI type
    // selection to the projection, but require a single logical layout.
    for def in defs {
        if Declaration::read(def)? != first {
            return Err(format!("conflicting COM metadata for {name}"));
        }
    }
    Ok(first)
}

fn iid(def: TypeDef<'_>) -> Result<u128, String> {
    let Some(attr) = def.find_attribute("GuidAttribute") else {
        return Ok(0);
    };
    let values = attr.value();
    let [(_, Value::U32(a)), (_, Value::U16(b)), (_, Value::U16(c)), bytes @ ..] =
        values.as_slice()
    else {
        return Err(format!("invalid IID for {}", def.name()));
    };
    let mut id = (u128::from(*a) << 32) | (u128::from(*b) << 16) | u128::from(*c);
    if bytes.len() != 8 {
        return Err(format!("invalid IID for {}", def.name()));
    }
    for (_, byte) in bytes {
        let Value::U8(byte) = byte else {
            return Err(format!("invalid IID for {}", def.name()));
        };
        id = (id << 8) | u128::from(*byte);
    }
    Ok(id)
}

impl Declaration {
    fn read(def: TypeDef<'static>) -> Result<Self, String> {
        let mut bases = def.interface_impls().map(|b| b.interface(&[]));
        let base = match (bases.next(), bases.next()) {
            (None, None) => None,
            (Some(windows_metadata::Type::ClassName(base)), None)
                if base.namespace == "Windows.Win32" =>
            {
                Some(base.name)
            }
            _ => return Err(format!("unsupported COM base on {}", def.name())),
        };
        // Upstream validates override indices and signatures. The original
        // declaration remains the owner; redeclarations allocate no new slot.
        let slots = def
            .methods()
            .filter(|m| m.find_attribute("NativeOverrideSlotAttribute").is_none())
            .map(|m| Slot {
                name: m.name(),
                arity: m.signature(&[]).types.len(),
                special: m.flags().contains(MethodAttributes::SpecialName),
            })
            .collect();
        Ok(Self {
            iid: iid(def)?,
            base,
            slots,
        })
    }

    pub(super) fn verify(&self, table: &ItemStruct) -> Result<(), String> {
        let mut fields = table.fields.iter();
        if let Some(base) = &self.base {
            let prefix = fields.next().ok_or("empty COM interface")?;
            let valid = match &prefix.ty {
                ty if base == "IUnknown" => *ty == parse_quote!(windows_core::IUnknown_Vtbl),
                ty if base == "IInspectable" => {
                    *ty == parse_quote!(windows_core::IInspectable_Vtbl)
                }
                Type::Path(p) => p.path.is_ident(format!("{base}_Vtbl").as_str()),
                _ => false,
            };
            if !valid
                || !prefix.attrs.is_empty()
                || prefix.ident.as_ref().is_none_or(|id| id != "base__")
            {
                return Err(format!(
                    "COM base mismatch for {}: expected {base}",
                    table.ident
                ));
            }
        }
        if fields.len() != self.slots.len() {
            return Err(format!("COM slot count mismatch for {}", table.ident));
        }
        let mut seen = BTreeSet::new();
        for (slot, field) in self.slots.iter().zip(fields) {
            let id = field.ident.as_ref().ok_or("unnamed COM slot")?.to_string();
            // Accessors and overloads may be renamed. Check ordinary names
            // and ABI arity (including this and a possible struct result).
            let renamed = !seen.insert(slot.name) || slot.special;
            let valid = match &field.ty {
                Type::BareFn(f) => {
                    f.inputs.len() == slot.arity + 1
                        || (f.inputs.len() == slot.arity + 2
                            && matches!(f.output, syn::ReturnType::Default)
                            && matches!(f.inputs[1].ty, Type::Ptr(_)))
                }
                ty => *ty == parse_quote!(usize),
            };
            if !valid
                || !field.attrs.is_empty()
                || (!renamed && id.trim_start_matches("r#") != slot.name)
            {
                return Err(format!(
                    "COM slot mismatch for {}.{}: {id}",
                    table.ident, slot.name
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "sdk.rs"]
mod sdk;
