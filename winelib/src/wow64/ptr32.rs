// Embedded in guest bindings. Keep this helper independent of the generator.
use super::winelib_error::{Error, Result};
use core::marker::PhantomData;
use core::mem::{align_of, size_of, size_of_val};
use core::ptr;

/// An address, not a borrow. A copied pointer can outlive its allocation.
#[repr(transparent)]
pub struct Ptr32<T>(u32, PhantomData<*mut T>);

impl<T> Copy for Ptr32<T> {}
impl<T> Clone for Ptr32<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Ptr32<T> {
    pub const fn null() -> Self {
        Self::from_addr(0)
    }

    /// Preserve an opaque PE32 address or handle, including pseudo-handles.
    /// This does not check alignment, mapping or ownership.
    pub const fn from_addr(address: u32) -> Self {
        Self(address, PhantomData)
    }

    pub const fn is_null(self) -> bool {
        self.0 == 0
    }

    pub const fn addr(self) -> u32 {
        self.0
    }

    /// Zero-extend the address. The caller must ensure provenance, validity,
    /// lifetime and aliasing before dereferencing the returned raw pointer.
    pub fn as_ptr(self) -> *mut T {
        if self.is_null() {
            ptr::null_mut()
        } else {
            ptr::with_exposed_provenance_mut(self.addr() as usize)
        }
    }

    /// Check numeric representability only, not whether the memory is mapped.
    pub fn try_from_ptr(pointer: *mut T) -> Result<Self> {
        if pointer.is_null() {
            return Ok(Self::null());
        }
        Self::from_range(pointer, size_of::<T>())
    }

    pub fn try_from_slice(slice: &mut [T]) -> Result<Self> {
        let size = size_of_val(slice);
        Self::from_range(slice.as_mut_ptr(), size)
    }

    pub(super) fn from_range(pointer: *mut T, bytes: usize) -> Result<Self> {
        let address = pointer.expose_provenance();
        let offset = bytes.checked_sub(1).ok_or(Error::InvalidLayout)?;
        let last = address.checked_add(offset).ok_or(Error::InvalidPointer)?;
        if last > u32::MAX as usize || !address.is_multiple_of(align_of::<T>()) {
            return Err(Error::InvalidPointer);
        }
        Ok(Self(address as u32, PhantomData))
    }
}

impl<T> Default for Ptr32<T> {
    fn default() -> Self {
        Self::null()
    }
}
