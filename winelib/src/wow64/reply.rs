// Also embedded in standalone bindings. Mirrors reply.h.in. Only integers
// cross the boundary; validate the discriminant before trusting the payload.
use super::winelib_error::{Error, NtStatus, Result};

/// Raw reply from the PE32 dispatcher. Validate before interpreting its fields.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Wow64Reply {
    /// Uninterpreted return bits, not a success indicator.
    pub value: u64,
    /// Windows last-error value captured at return.
    pub last_error: u32,
    /// Operation tag expected by the caller.
    pub tag: u32,
    /// Discriminator for return, rejection, wrong thread or callback failure.
    pub outcome: u32,
    /// Bridge status, independent of the DLL result.
    pub status: i32,
}

const _: () = assert!(core::mem::size_of::<Wow64Reply>() == 24);

impl Wow64Reply {
    /// Validate a v2 reply from the matching dispatcher.
    #[doc(hidden)]
    pub fn checked(self, tag: u32, allows_callback: bool) -> Result<Self> {
        if self.tag != tag {
            return Err(Error::ProtocolMismatch);
        }
        let status = NtStatus(self.status);
        // Only the exact rejection shape emitted by winelib_reject is
        // sufficient evidence to tell an application it did not execute.
        const INVALID_PARAMETER: i32 = 0xc000000d_u32 as i32;
        let empty = self.value == 0 && self.last_error == 0;
        match (self.outcome, self.status) {
            (0, 0) => Ok(self),
            (1, INVALID_PARAMETER) if empty => Err(Error::Rejected(status)),
            (2, INVALID_PARAMETER) if empty => Err(Error::WrongThread(status)),
            (3, n) if n != 0 && allows_callback => Err(Error::CallbackFailed {
                status,
                value: self.value,
                last_error: self.last_error,
            }),
            _ => Err(Error::ProtocolMismatch),
        }
    }
}
