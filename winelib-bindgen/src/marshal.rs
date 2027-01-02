//! Only reviewed synchronous borrows are eligible. WinMD supplies argument
//! roles; the sys declaration supplies the target's Rust spelling.
mod emit;
pub(super) use emit::generate;
use std::collections::BTreeSet;
use windows_metadata::{
    reader::{
        BufferRelationship as Buffer, Item, MethodParam, ParamDirection as Dir, TypeCategory,
    },
    HasAttributes, Type,
};

// Registration asserts that no adapted pointer escapes, no pointer identity
// matters and initialized output storage may be copied back on every return.
// Never infer this from the presence of [out] or BufferAttribute.
const REVIEWED: &[(&str, &str)] = &[
    (
        "GetModuleHandleW",
        "None selects the process image. The returned handle is borrowed; keep the module loaded.",
    ),
    (
        "GetModuleFileNameW",
        "Keep the module loaded. A count equal to capacity indicates truncation.",
    ),
    (
        "GetExitCodeProcess",
        "Use a process handle with query access. Only read the output on success.",
    ),
    (
        "GetExitCodeThread",
        "Use a thread handle with query access. Only read the output on success.",
    ),
    (
        "GetFileAttributesW",
        "Supply a valid path; INVALID_FILE_ATTRIBUTES signals failure.",
    ),
    (
        "GetWindowThreadProcessId",
        "Supply a live window. None omits the process ID.",
    ),
    (
        "GetCurrentDirectoryW",
        "None queries capacity. The working directory is shared by all threads.",
    ),
    (
        "GetUserDefaultLocaleName",
        "The returned count includes the terminator on success.",
    ),
    ("StrCmpW", "Both inputs must be terminated strings."),
    ("StrCmpIW", "Both inputs must be terminated strings."),
    ("UrlIsW", "Pass a valid URLIS selector."),
    (
        "MessageBoxW",
        "The modal loop may reenter application code. Keep any owner window live.",
    ),
    (
        "HashData",
        "Use nonempty disjoint byte slices. Only interpret the output on success.",
    ),
];

#[derive(Debug, Clone, Copy, PartialEq)]
enum Shape {
    Value,
    Handle,
    Wide,
    ScalarOut,
    WideOut(usize),
    BytesIn(usize),
    BytesOut(usize),
    Count,
}

struct Arg {
    shape: Shape,
    optional: bool,
}

pub(super) struct Plan {
    name: &'static str,
    contract: &'static str,
    args: Vec<Arg>,
}

impl Plan {
    pub(super) fn preserve_error(&self) -> bool {
        // Temporary wide strings may run a user-provided global allocator
        // on drop. The PE32 scratch allocator already preserves LastError.
        self.args.iter().any(|a| a.shape == Shape::Wide)
    }
}

pub(super) fn plans(names: &BTreeSet<String>) -> Result<Vec<Plan>, String> {
    names
        .iter()
        .map(|name| {
            let &(name, contract) = REVIEWED
                .iter()
                .find(|(n, _)| *n == name)
                .ok_or_else(|| format!("no synchronous marshaling contract for {name}"))?;
            let args = classify(name)
                .ok_or_else(|| format!("unsupported WinMD marshaling signature for {name}"))?;
            Ok(Plan {
                name,
                contract,
                args,
            })
        })
        .collect()
}

// Do not equate arbitrary single-field records with native typedefs. Stop
// before erasing nominal handle identity or changing guest pointer width.
fn resolve(mut ty: Type) -> Option<Type> {
    for _ in 0..32 {
        let Type::ValueName(n) = &ty else {
            return Some(ty);
        };
        if n.namespace != "Windows.Win32" || !n.generics.is_empty() {
            return None;
        }
        if crate::projection::opaque(&n.name) {
            return Some(ty);
        }
        let mut defs = crate::winmd_index().ok()?.get(&n.namespace, &n.name);
        let def = defs.next()?;
        if defs.next().is_some()
            || !(def.has_attribute("NativeTypedefAttribute")
                || (def.category() == TypeCategory::Enum
                    && !def.has_attribute("ScopedEnumAttribute")))
        {
            return None;
        }
        ty = def.underlying_type()?;
    }
    None
}

fn value(ty: &Type) -> Option<Shape> {
    match resolve(ty.clone())? {
        Type::I32 | Type::U32 => Some(Shape::Value),
        Type::ValueName(n) if crate::projection::opaque(&n.name) => Some(Shape::Handle),
        _ => None,
    }
}

fn argument(ty: &Type, p: MethodParam<'_>) -> Option<Shape> {
    if p.is_reserved()
        || p.is_retval_attribute()
        || p.has_attribute("ComOutPtrAttribute")
        || p.has_attribute("NullNullTerminatedAttribute")
    {
        return None;
    }
    let dir = p.direction();
    let optional = p.is_optional();
    let is_wide = |a, b| {
        *ty == Type::value_named("Windows.Win32", a) || *ty == Type::value_named("Windows.Win32", b)
    };
    if p.has_attribute("BufferAttribute") {
        return match (p.buffer_relationship()?, dir) {
            (Buffer::ElementsParam(i), Dir::Output) if is_wide("LPWSTR", "PWSTR") => {
                Some(Shape::WideOut(i.try_into().ok()?))
            }
            (Buffer::BytesParam(i), _) if !optional && !p.has_attribute("IncompleteAttribute") => {
                let Type::PtrMut(inner, 1) = resolve(ty.clone())? else {
                    return None;
                };
                if resolve(*inner)? != Type::U8 {
                    return None;
                }
                let count = i.try_into().ok()?;
                match dir {
                    Dir::Input if p.has_attribute("ReadOnlyAttribute") => {
                        Some(Shape::BytesIn(count))
                    }
                    Dir::Output => Some(Shape::BytesOut(count)),
                    _ => None,
                }
            }
            _ => None,
        };
    }
    if p.has_attribute("IncompleteAttribute") {
        return None;
    }
    match dir {
        Dir::Input if is_wide("LPCWSTR", "PCWSTR") => Some(Shape::Wide),
        Dir::Input | Dir::Unspecified => value(ty),
        Dir::Output => {
            let Type::PtrMut(inner, 1) = resolve(ty.clone())? else {
                return None;
            };
            (resolve(*inner)? == Type::U32).then_some(Shape::ScalarOut)
        }
        _ => None,
    }
}

fn classify(name: &str) -> Option<Vec<Arg>> {
    let mut items = crate::winmd_index().ok()?.get_item("Windows.Win32", name);
    let (Some(Item::Fn(method)), None) = (items.next(), items.next()) else {
        return None;
    };
    let sig = method.signature(&[]);
    value(&sig.return_type)?;
    let rows = method.params_by_sequence(sig.types.len()).ok()?;
    let mut args = sig
        .types
        .iter()
        .zip(rows.params())
        .map(|(ty, row)| {
            let p = (*row)?;
            Some(Arg {
                shape: argument(ty, p)?,
                optional: p.is_optional(),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    pair_counts(&mut args)?;
    Some(args)
}

fn pair_counts(args: &mut [Arg]) -> Option<()> {
    for i in 0..args.len() {
        match args[i].shape {
            Shape::WideOut(j) | Shape::BytesIn(j) | Shape::BytesOut(j) => {
                let count = args.get_mut(j)?;
                if count.optional || count.shape != Shape::Value {
                    return None;
                }
                // A shared length cannot be silently removed twice.
                count.shape = Shape::Count;
            }
            Shape::Value if args[i].optional => return None,
            _ => (),
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reviewed_shapes() {
        let names = REVIEWED.iter().map(|(n, _)| n.to_string()).collect();
        let checked = plans(&names).unwrap();
        assert_eq!(checked.len(), REVIEWED.len());
        for n in [
            "ReadFile",
            "MultiByteToWideChar",
            "GetFullPathNameW",
            "Unknown",
        ] {
            assert!(plans(&[n.to_owned()].into()).is_err());
            assert!(classify(n).is_none());
        }
        assert!(plans(&["GetPrivateProfileIntW".to_owned()].into()).is_err());
        assert!(classify("GetPrivateProfileIntW").is_some());
    }

    #[test]
    fn reviewed_adapters_use_the_same_sys_imports_on_both_paths() {
        let names = REVIEWED.iter().map(|(n, _)| n.to_string()).collect();
        let checked = plans(&names).unwrap();
        let dir = std::env::temp_dir().join(format!("winelib-marshal-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let (_, raw) = windows_bindgen::builder()
            .sys()
            .filters(&names)
            .output(dir.join("raw.rs"))
            .write_diff();
        std::fs::remove_dir_all(dir).unwrap();
        for pe32 in [false, true] {
            let surface = generate(&checked, &raw, pe32).unwrap();
            assert!(surface.shlwapi);
            let code = surface.code;
            assert_eq!(code.matches("pub unsafe fn").count(), names.len());
            assert_eq!(code.contains("wow64::__with_bytes"), pe32);
            assert_eq!(code.contains("wow64::__with_optional_output"), pe32);
            assert!(code.contains("Option<&mut u32>"));
            assert!(code.contains("Option<&mut [u16]>"));
            assert!(code.contains("super::URLIS"));
            assert!(code.contains("super::SetLastError"));
            assert!(code.contains("super::GetLastError"));
        }
        assert!(generate(&checked, "", false).is_err());
        assert!(generate(&checked, &raw.repeat(2), true).is_err());
    }

    #[test]
    fn count_must_be_a_unique_required_input() {
        use Shape::*;
        for shapes in [
            vec![WideOut(0)],
            vec![WideOut(1)],
            vec![WideOut(1), ScalarOut],
            vec![BytesIn(1), Value, BytesOut(1)],
        ] {
            let mut args = shapes
                .into_iter()
                .map(|shape| Arg {
                    shape,
                    optional: false,
                })
                .collect::<Vec<_>>();
            assert!(pair_counts(&mut args).is_none());
        }
    }
}
