// Also embedded in standalone bindings. Mirrors reply.h.in. Only integers
// cross the boundary; validate the discriminant before trusting the payload.
use super::winelib_error::{Error, NtStatus, Result};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Wow64Reply {
    pub value: u64,
    pub last_error: u32,
    pub tag: u32,
    pub outcome: u32,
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
