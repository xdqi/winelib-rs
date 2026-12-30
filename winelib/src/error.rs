// Also embedded in standalone bindings. Keep independent of Wine and std.
use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

/// The signed status returned at an NT or Wine boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct NtStatus(pub i32);

/// A Win32 code captured at a known failing operation, not a DLL result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub struct Win32Error(pub u32);

impl fmt::Display for NtStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NTSTATUS {:#010x}", self.0)
    }
}
impl core::error::Error for NtStatus {}

impl fmt::Display for Win32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Win32 error {}", self.0)
    }
}
impl core::error::Error for Win32Error {}

/// Evidence about one attempted call, never a recommendation to retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Execution {
    /// The dispatcher rejected the request before entering the target.
    NotExecuted,
    /// The target returned. Its side effects have not been rolled back.
    Returned,
    /// No reliable evidence, or the error is not about a dispatched call.
    Unknown,
}

/// Library failures only. The application interprets the DLL's return value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    InvalidPath,
    InteriorNul,
    Module(Win32Error),
    MissingExport {
        name: &'static str,
        code: Win32Error,
    },
    Unload(Win32Error),
    InvalidLayout,
    InvalidPointer,
    ArenaExhausted,
    AllocationFailed,
    Map(NtStatus),
    /// The mapping failed range validation before the closure ran. Releasing
    /// that allocation also failed, with the given NTSTATUS.
    InvalidMappingAndRelease(NtStatus),
    Release(NtStatus),
    Transport(NtStatus),
    ProtocolMismatch,
    WrongThread(NtStatus),
    Rejected(NtStatus),
    /// The callback bridge failed, not the callback's business logic.
    /// `value` is the untyped PE32 return slot, not a new success result.
    CallbackFailed {
        status: NtStatus,
        value: u64,
        last_error: u32,
    },
}

impl Error {
    /// Classify a call failure without inferring execution from a numeric code.
    pub const fn execution(&self) -> Execution {
        match self {
            Self::Rejected(_) | Self::WrongThread(_) => Execution::NotExecuted,
            Self::CallbackFailed { .. } => Execution::Returned,
            _ => Execution::Unknown,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath => f.write_str("invalid DLL path"),
            Self::InteriorNul => f.write_str("NUL inside a terminated guest string"),
            Self::Module(e) => write!(f, "DLL load failed: {e}"),
            Self::MissingExport { name, code } => write!(f, "cannot resolve export {name}: {code}"),
            Self::Unload(e) => write!(f, "FreeLibrary failed: {e}"),
            Self::InvalidLayout => f.write_str("empty or invalid guest layout"),
            Self::InvalidPointer => f.write_str("null, unaligned or out-of-range guest address"),
            Self::InvalidMappingAndRelease(e) => write!(f, "invalid guest mapping; release also failed: {e}"),
            Self::ArenaExhausted => f.write_str("no aligned space left in the guest arena"),
            Self::AllocationFailed => f.write_str("host allocation failed"),
            Self::Map(e) => write!(f, "guest mapping failed: {e}"),
            Self::Release(e) => write!(f, "guest mapping release failed: {e}"),
            Self::Transport(e) => write!(f, "transport failed (execution unknown): {e}"),
            Self::ProtocolMismatch => f.write_str("invalid bridge reply (execution unknown)"),
            Self::WrongThread(e) => write!(f, "wrong Wine thread; call not executed: {e}"),
            Self::Rejected(e) => write!(f, "request rejected before execution: {e}"),
            Self::CallbackFailed { status, value, last_error } => write!(f,
                "callback bridge failed: {status}; DLL returned {value:#x}, last-error {last_error}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Module(e) | Self::MissingExport { code: e, .. } | Self::Unload(e) => Some(e),
            Self::Map(e)
            | Self::InvalidMappingAndRelease(e)
            | Self::Release(e)
            | Self::Transport(e)
            | Self::WrongThread(e)
            | Self::Rejected(e)
            | Self::CallbackFailed { status: e, .. } => Some(e),
            _ => None,
        }
    }
}
