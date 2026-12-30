// Also embedded in standalone bindings. Keep independent of Wine and std.
use core::fmt;

/// Result of a fallible Winelib operation, not a Windows success predicate.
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
    /// The DLL path is empty, contains a NUL or exceeds the loader's length limit.
    InvalidPath,
    /// A terminated string would have an embedded NUL before its end.
    InteriorNul,
    /// Windows could not load the requested module or one of its dependencies.
    Module(Win32Error),
    /// Symbol lookup failed. An absent optional export is normally `None` instead.
    MissingExport {
        /// Exact export name requested by the generated binding.
        name: &'static str,
        /// Last error captured at the failed lookup.
        code: Win32Error,
    },
    /// Windows could not release the module reference.
    Unload(Win32Error),
    /// A requested layout overflowed or a nonempty memory range was required.
    InvalidLayout,
    /// The address is null where forbidden, misaligned or outside the guest range.
    InvalidPointer,
    /// The caller has no active Wine scope or a Wine worker could not start.
    WorkerUnavailable,
    /// A fallible allocation or capacity reservation failed.
    AllocationFailed,
    /// Wine could not map the requested guest memory.
    Map(NtStatus),
    /// Communication with the dispatcher failed; the target may have run.
    Transport(NtStatus),
    /// Incompatible pairing or malformed reply. Do not assume the call was skipped.
    ProtocolMismatch,
    /// The request was not dispatched on the expected Wine thread.
    WrongThread(NtStatus),
    /// The dispatcher rejected the request before invoking the target.
    Rejected(NtStatus),
    /// The callback bridge failed, not the callback's business logic.
    /// `value` is the untyped PE32 return slot, not a new success result.
    CallbackFailed {
        /// Failure reported by the callback bridge.
        status: NtStatus,
        /// Raw return bits from the completed DLL call.
        value: u64,
        /// Last-error value captured before returning to Rust.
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
            Self::WorkerUnavailable => f.write_str("Wine worker unavailable: check live scope, application lifetime, stack space and PIDFD_THREAD support"),
            Self::AllocationFailed => f.write_str("allocation failed"),
            Self::Map(e) => write!(f, "guest mapping failed: {e}"),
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
            | Self::Transport(e)
            | Self::WrongThread(e)
            | Self::Rejected(e)
            | Self::CallbackFailed { status: e, .. } => Some(e),
            _ => None,
        }
    }
}
