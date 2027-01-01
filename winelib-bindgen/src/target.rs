use std::str::FromStr;
use syn::{punctuated::Punctuated, Attribute, Expr, ExprLit, Lit, Meta, Token};

/// Target of the application, independent of the host running the generator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Target {
    /// Linux or macOS x86-64, for Win64 or a 64-bit consumer of PE32/PE64 data.
    #[default]
    X86_64,
    /// Linux i686, for native Win32 calls with 32-bit Unix Wine.
    I386,
    /// Linux AArch64, for pure native ARM64 (`0xaa64`) Windows calls or a 64-bit consumer.
    Aarch64,
}

impl FromStr for Target {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "x86_64" | "x86_64-unknown-linux-gnu" | "x86_64-apple-darwin" => Ok(Self::X86_64),
            "i386" | "i686" | "i686-unknown-linux-gnu" => Ok(Self::I386),
            "aarch64" | "aarch64-unknown-linux-gnu" => Ok(Self::Aarch64),
            _ => Err(format!(
                "unsupported target {value}; expected x86_64 (Linux GNU / macOS), aarch64 (Linux GNU) or i386 (Linux GNU)"
            )),
        }
    }
}

impl Target {
    /// The full Linux GNU Rust target triple to pass to Cargo.
    pub fn triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-gnu",
            Self::I386 => "i686-unknown-linux-gnu",
            Self::Aarch64 => "aarch64-unknown-linux-gnu",
        }
    }

    /// `WINEARCH` value for a matching native prefix (`win64` or `win32`).
    pub fn wine_arch(self) -> &'static str {
        match self {
            Self::X86_64 | Self::Aarch64 => "win64",
            Self::I386 => "win32",
        }
    }

    pub(crate) fn arch(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::I386 => "x86",
            Self::Aarch64 => "aarch64",
        }
    }

    pub(crate) fn width(self) -> &'static str {
        match self {
            Self::X86_64 | Self::Aarch64 => "64",
            Self::I386 => "32",
        }
    }

    pub(crate) fn enabled(self, attrs: &[Attribute]) -> Result<bool, String> {
        let mut enabled = true;
        for attr in attrs {
            if attr.path().is_ident("cfg") {
                let condition = attr.parse_args::<Meta>().map_err(|e| e.to_string())?;
                enabled &= self.matches(&condition)?;
            } else if attr.path().is_ident("cfg_attr") {
                return Err("unsupported cfg_attr in WinMD output".into());
            }
        }
        Ok(enabled)
    }

    // Evaluate only the target predicates emitted by the pinned generator.
    // Do not short-circuit past an unfamiliar predicate.
    fn matches(self, condition: &Meta) -> Result<bool, String> {
        match condition {
            Meta::NameValue(pair) => {
                if let Expr::Lit(ExprLit {
                    lit: Lit::Str(value),
                    ..
                }) = &pair.value
                {
                    if pair.path.is_ident("target_arch") {
                        return Ok(value.value() == self.arch());
                    }
                    if pair.path.is_ident("target_pointer_width") {
                        return Ok(value.value() == self.width());
                    }
                }
            }
            Meta::List(list) => {
                let args = list
                    .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
                    .map_err(|e| e.to_string())?;
                let values = args
                    .iter()
                    .map(|arg| self.matches(arg))
                    .collect::<Result<Vec<_>, _>>()?;
                if list.path.is_ident("any") {
                    return Ok(values.contains(&true));
                }
                if list.path.is_ident("all") {
                    return Ok(!values.contains(&false));
                }
                if list.path.is_ident("not") && values.len() == 1 {
                    return Ok(!values[0]);
                }
            }
            _ => {}
        }
        Err(format!("unsupported WinMD cfg: {condition:?}"))
    }
}
