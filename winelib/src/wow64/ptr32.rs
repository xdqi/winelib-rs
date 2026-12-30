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

    /// Read one non-null, non-zero-sized guest object for the duration of `f`.
    /// Invalid dimensions return an error without calling `f`.
    ///
    /// # Safety
    /// For a numerically valid address, uphold the same requirements as
    /// [`Self::try_with_slice`] with one element.
    ///
    /// ```compile_fail
    /// fn escape(p: winelib::Ptr32<u8>) -> winelib::Result<&'static u8> {
    ///     unsafe { p.try_with_ref(|value| value) }
    /// }
    /// ```
    pub unsafe fn try_with_ref<R>(self, f: impl FnOnce(&T) -> R) -> Result<R> {
        // SAFETY: the caller guarantees the same contract for a single T.
        unsafe { self.try_with_slice(1, |items| f(&items[0])) }
    }

    /// Read `len` elements, not bytes. Zero length passes `&[]` to `f` without
    /// inspecting the address. Check [`Self::is_null`] first if absence matters.
    /// Nonempty reads reject zero-sized elements, invalid array layouts, null,
    /// misalignment and ranges crossing the last PE32 byte before calling `f`.
    ///
    /// # Safety
    /// For nonempty ranges passing the numeric checks, `as_ptr()` must have
    /// valid provenance for one readable allocation containing `len` initialized,
    /// valid values of `T` with the guest layout. Keep it live and shared-borrow
    /// compatible throughout `f`, including any re-entry into the DLL. No mapping,
    /// lifetime or nested pointer checks are performed.
    ///
    /// ```compile_fail
    /// fn escape(p: winelib::Ptr32<u8>) -> winelib::Result<&'static [u8]> {
    ///     unsafe { p.try_with_slice(2, |items| items) }
    /// }
    /// ```
    pub unsafe fn try_with_slice<R>(self, len: u32, f: impl FnOnce(&[T]) -> R) -> Result<R> {
        if len == 0 {
            return Ok(f(&[]));
        }
        let len = len as usize;
        let layout = core::alloc::Layout::array::<T>(len).map_err(|_| Error::InvalidLayout)?;
        Self::check_range(self.addr() as usize, layout.size())?;
        // SAFETY: Layout bounds the byte count by isize::MAX. The range is
        // non-null, aligned and representable; the caller guarantees the rest.
        let items = unsafe { core::slice::from_raw_parts(self.as_ptr(), len) };
        Ok(f(items))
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
        Self::check_range(address, bytes)?;
        Ok(Self::from_addr(address as u32))
    }

    fn check_range(address: usize, bytes: usize) -> Result<()> {
        let offset = bytes.checked_sub(1).ok_or(Error::InvalidLayout)?;
        let last = address.checked_add(offset).ok_or(Error::InvalidPointer)?;
        if address == 0 || last > u32::MAX as usize || !address.is_multiple_of(align_of::<T>()) {
            return Err(Error::InvalidPointer);
        }
        Ok(())
    }
}

impl<T> Default for Ptr32<T> {
    fn default() -> Self {
        Self::null()
    }
}
