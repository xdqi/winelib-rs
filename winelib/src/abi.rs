//! Explicit, destination-directed conversions for projected storage.

#[doc(hidden)]
pub trait Abi<Dst> {
    fn convert(self, field: &str) -> Dst;
}

impl<T> Abi<T> for T {
    fn convert(self, _: &str) -> T {
        self
    }
}

/// Convert one unambiguous value into the destination field's ABI storage.
/// No borrow is extended and no pointed-to object is copied. Use [`crate::abi!`]
/// for a whole generated record, where each field has a known destination.
///
/// # Aborts
///
/// A value that cannot be represented in its PE32 destination aborts the
/// process. For recoverable input validation, use `u32::try_from` for sizes
/// or `Ptr32::try_from_ptr` for guest data pointers before the call.
pub fn abi<Dst, Src: Abi<Dst>>(value: Src) -> Dst {
    abi_at(value, "abi")
}

#[doc(hidden)]
pub fn abi_at<Dst, Src: Abi<Dst>>(value: Src, field: &str) -> Dst {
    value.convert(field)
}

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
mod pe32 {
    use super::Abi;
    use crate::{
        fatal,
        wow64::{Handle, Handle32},
        ConstPtr32, Ptr32,
    };

    impl Abi<u32> for usize {
        fn convert(self, field: &str) -> u32 {
            self.try_into()
                .unwrap_or_else(|_| fatal(format_args!("{field}: {self:#x} exceeds u32")))
        }
    }
    impl Abi<i32> for isize {
        fn convert(self, field: &str) -> i32 {
            self.try_into()
                .unwrap_or_else(|_| fatal(format_args!("{field}: {self} does not fit i32")))
        }
    }
    impl Abi<Handle32> for Handle {
        fn convert(self, field: &str) -> Handle32 {
            let bits = self.0 as u32;
            if bits as usize != self.0 && bits as i32 as isize as usize != self.0 {
                fatal(format_args!("{field}: invalid PE32 handle {:#x}", self.0));
            }
            Handle32(bits)
        }
    }
    impl<T> Abi<Ptr32<T>> for *mut T {
        fn convert(self, field: &str) -> Ptr32<T> {
            Ptr32::try_from_ptr(self).unwrap_or_else(|e| {
                fatal(format_args!("{field}: {self:p} + {}: {e}", size_of::<T>()))
            })
        }
    }
    impl<T> Abi<ConstPtr32<T>> for *const T {
        fn convert(self, field: &str) -> ConstPtr32<T> {
            ConstPtr32::try_from_ptr(self).unwrap_or_else(|e| {
                fatal(format_args!("{field}: {self:p} + {}: {e}", size_of::<T>()))
            })
        }
    }
    impl<T> Abi<ConstPtr32<T>> for *mut T {
        fn convert(self, field: &str) -> ConstPtr32<T> {
            self.cast_const().convert(field)
        }
    }
}
