//! Encode a checked declaration module as Win32 metadata. Only the writer
//! knows about the source AST; consumers use the serialized contract.
use super::*;
use windows_metadata::{
    writer::{AttributeType, File, HasAttribute, MemberRefParent, TypeDefOrRef},
    FieldAttributes, MethodAttributes, MethodCallAttributes, MethodImplAttributes,
    PInvokeAttributes, ParamAttributes, Signature, Type as Md, TypeAttributes, TypeName, Value,
};

pub(super) const TYPES: &str = "Winelib.Types";
pub(super) const EXPORTS: &str = "Winelib.Exports";
pub(super) const ALIAS: &str = "RustAliasAttribute";
pub(super) const NULLABLE: &str = "__WinelibNullable_";
// The path and module identity are runtime inputs. Never pass this logical
// import scope to the linker or use it as a LoadLibrary fallback.
pub(super) const MODULE: &str = "winelib_dynamic.dll";
const WIN32: &str = "Windows.Win32.Metadata";
const INTEROP: &str = "System.Runtime.InteropServices";

fn attribute(file: &mut File, owner: HasAttribute, ns: &str, name: &str, args: &[Value]) {
    let class = file.TypeRef(ns, name);
    let ctor = file.MemberRef(
        ".ctor",
        &Signature {
            types: args.iter().map(Value::ty).collect(),
            ..Signature::default()
        },
        MemberRefParent::TypeRef(class),
    );
    let values: Vec<_> = args.iter().map(|v| (String::new(), v.clone())).collect();
    file.Attribute(owner, AttributeType::MemberRef(ctor), &values);
}

fn typedef(file: &mut File, name: &str, ty: &Md) {
    let base = file.TypeRef("System", "ValueType");
    let td = file.TypeDef(
        TYPES,
        name,
        TypeDefOrRef::TypeRef(base),
        TypeAttributes::Public | TypeAttributes::Sealed | TypeAttributes::SequentialLayout,
    );
    attribute(
        file,
        HasAttribute::TypeDef(td),
        WIN32,
        "NativeTypedefAttribute",
        &[],
    );
    file.Field("Value", ty, FieldAttributes::Public);
}

pub(super) fn primitive(name: &str) -> Option<Md> {
    Some(match name {
        "u8" => Md::U8,
        "i8" => Md::I8,
        "u16" => Md::U16,
        "i16" => Md::I16,
        "u32" => Md::U32,
        "i32" => Md::I32,
        "u64" => Md::U64,
        "i64" => Md::I64,
        "usize" => Md::USize,
        "isize" => Md::ISize,
        "f32" => Md::F32,
        "f64" => Md::F64,
        _ => return None,
    })
}

struct Encoder<'a> {
    names: &'a BTreeSet<String>,
    functions: BTreeMap<String, &'a TypeBareFn>,
    nullable: BTreeSet<String>,
    aliases: BTreeMap<String, &'a Type>,
}

impl Encoder<'_> {
    // A transparent scalar/pointer alias keeps its WinMD name. By-value
    // records and arrays still require a calling convention adapter.
    fn terminal(&self, name: &str) -> Result<String, String> {
        let mut name = name.to_owned();
        for _ in 0..=self.aliases.len() {
            let Some(Type::Path(p)) = self.aliases.get(&name) else {
                return Ok(name);
            };
            let Some(id) = p.path.get_ident() else {
                return Ok(name);
            };
            name = id.to_string();
        }
        Err("cyclic ABI alias".into())
    }

    fn scalar_alias(&self, name: &str) -> Result<bool, String> {
        let name = self.terminal(name)?;
        Ok(primitive(&name).is_some()
            || self.functions.contains_key(&name)
            || self
                .aliases
                .get(&name)
                .is_some_and(|ty| matches!(ty, Type::Ptr(_)) || option_inner(ty).is_some()))
    }

    fn ty(&mut self, ty: &Type, by_value: bool) -> Result<Md, String> {
        match ty {
            Type::Ptr(p) => {
                let inner = Box::new(self.ty(&p.elem, false)?);
                if p.mutability.is_some() {
                    Ok(Md::PtrMut(inner, 1))
                } else {
                    Ok(Md::PtrConst(inner, 1))
                }
            }
            Type::Array(a) if !by_value => {
                let Expr::Lit(lit) = &a.len else {
                    return Err("unsupported ABI array length".into());
                };
                let syn::Lit::Int(len) = &lit.lit else {
                    return Err("expected integer ABI array length".into());
                };
                let n = len.base10_parse::<usize>().map_err(|e| e.to_string())?;
                if !(1..=0x1fff_ffff).contains(&n) {
                    return Err("unsupported WinMD array length".into());
                }
                Ok(Md::ArrayFixed(Box::new(self.ty(&a.elem, false)?), n))
            }
            Type::BareFn(f) => Ok(Md::FnPtr(Box::new(
                self.signature(f, MethodCallAttributes::STDCALL)?,
            ))),
            Type::Path(p) if p.qself.is_none() => {
                if let Some(id) = p.path.get_ident() {
                    let name = id.to_string();
                    if let Some(ty) = primitive(&name) {
                        return Ok(ty);
                    }
                    if self.functions.contains_key(&name) {
                        return Ok(Md::class_named(TYPES, &name));
                    }
                    if self.names.contains(&name) && (!by_value || self.scalar_alias(&name)?) {
                        return Ok(Md::value_named(TYPES, &name));
                    }
                }
                if !by_value && p.path == parse_quote!(core::ffi::c_void) {
                    return Ok(Md::Void);
                }
                // A transparent typedef carries nullability at the *use* site,
                // including inside pointers and arrays. Param.Optional cannot
                // express that distinction and sys projects all delegates as Option.
                if let Some(Type::Path(inner)) = option_inner(ty) {
                    if let Some(id) = inner.path.get_ident().filter(|_| inner.qself.is_none()) {
                        let name = id.to_string();
                        if self.functions.contains_key(&self.terminal(&name)?) {
                            self.nullable.insert(name.clone());
                            return Ok(Md::value_named(TYPES, &format!("{NULLABLE}{name}")));
                        }
                    }
                }
                Err(format!("unknown or unsupported ABI type: {ty:?}"))
            }
            _ => Err(format!("unsupported ABI type: {ty:?}")),
        }
    }

    fn signature(
        &mut self,
        f: &TypeBareFn,
        flags: MethodCallAttributes,
    ) -> Result<Signature, String> {
        if f.unsafety.is_none()
            || f.variadic.is_some()
            || f.lifetimes.is_some()
            || f.abi
                .as_ref()
                .and_then(|a| a.name.as_ref())
                .is_none_or(|s| s.value() != "system")
        {
            return Err("unsupported ABI signature: expected unsafe extern \"system\" fn".into());
        }
        if f.inputs.len() > u16::MAX as usize {
            return Err("too many WinMD parameters".into());
        }
        let mut types = Vec::new();
        for arg in &f.inputs {
            if !arg.attrs.is_empty() {
                return Err("unsupported argument attribute".into());
            }
            types.push(self.ty(&arg.ty, true)?);
        }
        let return_type = match &f.output {
            ReturnType::Default => Md::Void,
            ReturnType::Type(_, t) if matches!(&**t, Type::Tuple(tuple) if tuple.elems.is_empty()) => {
                Md::Void
            }
            ReturnType::Type(_, t) => self.ty(t, true)?,
        };
        Ok(Signature {
            flags,
            types,
            return_type,
        })
    }
}

fn method(
    file: &mut File,
    name: &str,
    sig: &Signature,
    flags: MethodAttributes,
) -> windows_metadata::writer::MethodDef {
    let m = file.MethodDef(
        name,
        sig,
        MethodAttributes::Public | flags,
        MethodImplAttributes::PreserveSig,
    );
    for i in 0..sig.types.len() {
        file.Param(
            &format!("arg{i}"),
            (i + 1) as u16,
            ParamAttributes::default(),
        );
    }
    m
}

pub(super) fn encode(
    types: &syn::File,
    names: &BTreeSet<String>,
    exports: &BTreeMap<String, Ident>,
    alignments: &BTreeMap<String, i32>,
) -> Result<Vec<u8>, String> {
    let mut file = File::new("Winelib");
    let mut enc = Encoder {
        names,
        functions: BTreeMap::new(),
        nullable: BTreeSet::new(),
        aliases: BTreeMap::new(),
    };
    for item in &types.items {
        if let Item::Type(t) = item {
            if let Type::BareFn(f) = &*t.ty {
                enc.functions.insert(t.ident.to_string(), f);
            } else {
                enc.aliases.insert(t.ident.to_string(), &t.ty);
            }
        }
    }
    let value = TypeDefOrRef::TypeRef(file.TypeRef("System", "ValueType"));
    let delegate = TypeDefOrRef::TypeRef(file.TypeRef("System", "MulticastDelegate"));
    let mut signatures = BTreeMap::new();
    for item in &types.items {
        match item {
            Item::Struct(_) | Item::Union(_) => {
                let (name, fields, union) = match item {
                    Item::Struct(s) => (
                        s.ident.to_string(),
                        s.fields.iter().collect::<Vec<_>>(),
                        false,
                    ),
                    Item::Union(u) => (u.ident.to_string(), u.fields.named.iter().collect(), true),
                    _ => unreachable!(),
                };
                let td = file.TypeDef(
                    TYPES,
                    &name,
                    value,
                    TypeAttributes::Public
                        | TypeAttributes::Sealed
                        | if union {
                            TypeAttributes::ExplicitLayout
                        } else {
                            TypeAttributes::SequentialLayout
                        },
                );
                if let Some(n) = alignments.get(&name) {
                    attribute(
                        &mut file,
                        HasAttribute::TypeDef(td),
                        WIN32,
                        "AlignmentAttribute",
                        &[Value::I32(*n)],
                    );
                }
                for field in fields {
                    public(&field.vis, &field.attrs)?;
                    let name = field.ident.as_ref().unwrap().to_string();
                    let row =
                        file.Field(&name, &enc.ty(&field.ty, false)?, FieldAttributes::Public);
                    if union {
                        file.FieldLayout(row, 0);
                    }
                }
            }
            Item::Type(t) => {
                let name = t.ident.to_string();
                if let Type::BareFn(f) = &*t.ty {
                    let td = file.TypeDef(
                        TYPES,
                        &name,
                        delegate,
                        TypeAttributes::Public | TypeAttributes::Sealed,
                    );
                    let mut sig = enc.signature(f, MethodCallAttributes::HASTHIS)?;
                    method(&mut file, "Invoke", &sig, MethodAttributes::Virtual);
                    attribute(
                        &mut file,
                        HasAttribute::TypeDef(td),
                        INTEROP,
                        "UnmanagedFunctionPointerAttribute",
                        &[Value::EnumValue(
                            TypeName::named(INTEROP, "CallingConvention"),
                            Box::new(Value::I32(1)),
                        )],
                    );
                    sig.flags = MethodCallAttributes::default();
                    signatures.insert(name, sig);
                } else {
                    typedef(&mut file, &name, &enc.ty(&t.ty, false)?);
                }
            }
            _ => unreachable!(),
        }
    }
    for name in std::mem::take(&mut enc.nullable) {
        let ty = if enc.functions.contains_key(&name) {
            Md::class_named(TYPES, &name)
        } else {
            Md::value_named(TYPES, &name)
        };
        typedef(&mut file, &format!("{NULLABLE}{name}"), &ty);
    }
    if !exports.is_empty() {
        let object = TypeDefOrRef::TypeRef(file.TypeRef("System", "Object"));
        file.TypeDef(
            EXPORTS,
            "Apis",
            object,
            TypeAttributes::Public | TypeAttributes::Sealed | TypeAttributes::Abstract,
        );
        for (symbol, alias) in exports {
            // Keep all public typedefs, but bind the export to the underlying
            // delegate. A transparent alias has no Invoke method of its own.
            let name = enc.terminal(&alias.to_string())?;
            let sig = signatures.get(&name).ok_or_else(|| {
                format!("{symbol}: expected a function pointer alias, got {alias}")
            })?;
            let m = method(
                &mut file,
                symbol,
                sig,
                MethodAttributes::Static | MethodAttributes::PInvokeImpl,
            );
            file.ImplMap(
                m,
                PInvokeAttributes::CallConvPlatformapi | PInvokeAttributes::NoMangle,
                symbol,
                MODULE,
            );
            attribute(
                &mut file,
                HasAttribute::MethodDef(m),
                EXPORTS,
                ALIAS,
                &[Value::Utf8(name)],
            );
        }
    }
    Ok(file.into_stream())
}
