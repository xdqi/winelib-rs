//! Initialized, arena-owned guest arrays and string code units.
use super::arena::{Arena, Lease};
use super::guest::Ptr32;
use super::typed::WowBox;
use super::winelib_error::{Error, Result};
use std::alloc::Layout;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};
use std::slice;

/// An initialized array at a stable PE32 address. Lengths count elements,
/// excluding any trailing terminator. Even an empty array owns a non-null slot.
/// The allocation cannot outlive the arena; a copied guest address is not a borrow.
///
/// ```compile_fail
/// fn escape(wine: &winelib::Wow64) -> winelib::Result<winelib::WowSlice<'static, u8>> {
///     wine.with_arena(4096, |arena| arena.str("temporary"))
/// }
/// ```
pub struct WowSlice<'a, T> {
    data: NonNull<T>,
    len: u32,
    _lease: Lease<'a>,
    _owns: PhantomData<T>,
}

impl Arena<'_> {
    /// Move a single value into guest memory without converting its layout.
    pub fn alloc<T>(&self, value: T) -> Result<WowBox<'_, T>> {
        WowBox::new_in(value, self)
    }

    /// Initialize each element independently. All-zero bytes need not be a valid `T`.
    pub fn alloc_slice<T: Default>(&self, len: usize) -> Result<WowSlice<'_, T>> {
        self.init(len, std::iter::repeat_with(T::default))
    }

    /// Copy a slice into guest storage. Pointers inside the elements are not followed.
    pub fn slice_copy<T: Copy>(&self, values: &[T]) -> Result<WowSlice<'_, T>> {
        let (mut owner, count) = self.reserve_slice::<T>(values.len())?;
        // SAFETY: the new lease is disjoint from all live slices, aligned and
        // large enough for the entire input. Copy directly, even for T larger
        // than the application stack. No element needs a temporary or a drop.
        unsafe { ptr::copy_nonoverlapping(values.as_ptr(), owner.data.as_ptr(), values.len()) };
        owner.len = count;
        Ok(owner)
    }

    /// Copy UTF-8 bytes, preserving embedded NULs, without a terminator.
    pub fn str(&self, text: &str) -> Result<WowSlice<'_, u8>> {
        self.slice_copy(text.as_bytes())
    }

    /// Copy UTF-8 and append a NUL outside the visible slice. Reject embedded NULs.
    pub fn cstr(&self, text: &str) -> Result<WowSlice<'_, u8>> {
        if text.contains('\0') {
            return Err(Error::InteriorNul);
        }
        self.terminated(text.len(), text.bytes(), 0)
    }

    /// Encode UTF-16 code units, preserving embedded NULs, without a terminator.
    pub fn wstr(&self, text: &str) -> Result<WowSlice<'_, u16>> {
        self.init(text.encode_utf16().count(), text.encode_utf16())
    }

    /// Encode UTF-16 and append a NUL outside the visible slice. Reject embedded NULs.
    pub fn wstr_z(&self, text: &str) -> Result<WowSlice<'_, u16>> {
        if text.contains('\0') {
            return Err(Error::InteriorNul);
        }
        self.terminated(text.encode_utf16().count(), text.encode_utf16(), 0)
    }

    fn terminated<T: Copy>(
        &self,
        len: usize,
        units: impl Iterator<Item = T>,
        nul: T,
    ) -> Result<WowSlice<'_, T>> {
        let slots = len.checked_add(1).ok_or(Error::InvalidLayout)?;
        let mut owner = self.init(slots, units.chain([nul]))?;
        // The hidden unit is Copy and needs no destructor. The lease covers it.
        owner.len -= 1;
        Ok(owner)
    }

    fn reserve_slice<T>(&self, len: usize) -> Result<(WowSlice<'_, T>, u32)> {
        let count = u32::try_from(len).map_err(|_| Error::InvalidLayout)?;
        let layout = Layout::array::<T>(len.max(1)).map_err(|_| Error::InvalidLayout)?;
        let (storage, lease) = self.reserve(layout)?;
        let data = storage.cast::<T>();
        Ptr32::from_range(data.as_ptr(), layout.size())?;
        let owner = WowSlice {
            data,
            len: 0,
            _lease: lease,
            _owns: PhantomData,
        };
        Ok((owner, count))
    }

    fn init<T>(&self, len: usize, values: impl Iterator<Item = T>) -> Result<WowSlice<'_, T>> {
        let (mut owner, count) = self.reserve_slice::<T>(len)?;
        let data = owner.data;
        for value in values.take(len) {
            // SAFETY: the lease reserves at least len aligned slots. Increment
            // only after writing, so unwind drops exactly the initialized prefix.
            unsafe { data.as_ptr().add(owner.len as usize).write(value) };
            owner.len += 1;
        }
        assert_eq!(owner.len, count);
        Ok(owner)
    }
}

impl<T> WowSlice<'_, T> {
    /// A non-owning address for foreign reads while this owner remains alive.
    pub fn as_ptr32(&self) -> Ptr32<T> {
        Ptr32::try_from_ptr(self.data.as_ptr()).expect("address checked at construction")
    }

    /// Foreign writes must preserve valid elements and not overlap Rust borrows.
    pub fn as_mut_ptr32(&mut self) -> Ptr32<T> {
        self.as_ptr32()
    }

    /// Convert the address and element count to an application-defined ABI record.
    /// Keep this owner alive through the last foreign use of the record.
    pub fn view<V: From<(Ptr32<T>, u32)>>(&self) -> V {
        V::from((self.as_ptr32(), self.len))
    }
}

impl<T> Deref for WowSlice<'_, T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        // SAFETY: only initialized elements are exposed, within the live lease.
        unsafe { slice::from_raw_parts(self.data.as_ptr(), self.len as usize) }
    }
}

impl<T> DerefMut for WowSlice<'_, T> {
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: the exclusive owner borrow covers the entire returned slice.
        unsafe { slice::from_raw_parts_mut(self.data.as_ptr(), self.len as usize) }
    }
}

impl<T> Drop for WowSlice<'_, T> {
    fn drop(&mut self) {
        // SAFETY: only the initialized prefix needs destruction, before lease release.
        let live = ptr::slice_from_raw_parts_mut(self.data.as_ptr(), self.len as usize);
        unsafe { live.drop_in_place() };
    }
}
