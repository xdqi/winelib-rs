// Also embedded in layout-only bindings, where guest_range checks width only.
use super::winelib_error::{Error, Result};
use core::{
    marker::PhantomData,
    mem::{align_of, size_of, size_of_val},
    ptr,
};

macro_rules! pointer_slot {
    ($name:ident, $raw:ty, $slice:ty, $access:ident, $restore:ident) => {
        /// A PE32 address, not a borrow or an ownership transfer.
        #[repr(transparent)]
        pub struct $name<T>(u32, PhantomData<$raw>);
        impl<T> Copy for $name<T> {}
        impl<T> Clone for $name<T> {
            fn clone(&self) -> Self {
                *self
            }
        }
        impl<T> Default for $name<T> {
            fn default() -> Self {
                Self::null()
            }
        }
        impl<T> $name<T> {
            pub const fn null() -> Self {
                Self(0, PhantomData)
            }
            pub const fn is_null(self) -> bool {
                self.0 == 0
            }
            pub const fn addr(self) -> u32 {
                self.0
            }
            pub fn as_ptr(self) -> $raw {
                ptr::$restore(self.addr() as usize)
            }

            pub fn try_from_ptr(pointer: $raw) -> Result<Self> {
                if pointer.is_null() {
                    return Ok(Self::null());
                }
                Self::from_range(pointer, size_of::<T>())
            }
            pub fn try_from_slice(slice: $slice) -> Result<Self> {
                let bytes = size_of_val(slice);
                Self::from_range(slice.$access(), bytes)
            }
            pub(super) fn from_range(pointer: $raw, bytes: usize) -> Result<Self> {
                let address = pointer.expose_provenance();
                Self::check_range(address, bytes)?;
                Ok(Self(address as u32, PhantomData))
            }
            fn check_range(address: usize, bytes: usize) -> Result<()> {
                let offset = bytes.checked_sub(1).ok_or(Error::InvalidLayout)?;
                let last = address.checked_add(offset).ok_or(Error::InvalidPointer)?;
                let (lowest, highest) = guest_range();
                if address < lowest || last > highest || !address.is_multiple_of(align_of::<T>()) {
                    return Err(Error::InvalidPointer);
                }
                Ok(())
            }
            /// # Safety
            /// Same as `try_with_slice` for one element.
            /// ```compile_fail
            /// fn escape(p: winelib::Ptr32<u8>) -> winelib::Result<&'static u8> {
            ///     unsafe { p.try_with_ref(|value| value) }
            /// }
            /// ```
            pub unsafe fn try_with_ref<R>(self, f: impl FnOnce(&T) -> R) -> Result<R> {
                unsafe { self.try_with_slice(1, |items| f(&items[0])) }
            }
            /// A zero count supplies an empty slice without using the address.
            /// # Safety
            /// For numerically valid, nonempty ranges, guarantee provenance and
            /// one live allocation of valid initialized values, compatible with a
            /// shared borrow throughout `f`, including re-entry. No mapping checks.
            /// ```compile_fail
            /// fn escape(p: winelib::ConstPtr32<u8>) -> winelib::Result<&'static [u8]> {
            ///     unsafe { p.try_with_slice(2, |items| items) }
            /// }
            /// ```
            pub unsafe fn try_with_slice<R>(
                self,
                len: u32,
                f: impl FnOnce(&[T]) -> R,
            ) -> Result<R> {
                if len == 0 {
                    return Ok(f(&[]));
                }
                let len = len as usize;
                let layout =
                    core::alloc::Layout::array::<T>(len).map_err(|_| Error::InvalidLayout)?;
                Self::check_range(self.addr() as usize, layout.size())?;
                Ok(f(unsafe {
                    core::slice::from_raw_parts(self.as_ptr(), len)
                }))
            }
        }
    };
}

pointer_slot!(
    Ptr32,
    *mut T,
    &mut [T],
    as_mut_ptr,
    with_exposed_provenance_mut
);
pointer_slot!(ConstPtr32, *const T, &[T], as_ptr, with_exposed_provenance);
