//! Non-owning PE32 addresses and scoped, typed ownership are separate contracts.
use super::arena::{Arena, Lease};
use std::alloc::Layout;
use std::marker::PhantomData;
use std::mem::{align_of, size_of, size_of_val};
use std::ops::{Deref, DerefMut};
use std::ptr::{self, NonNull};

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
        Self(0, PhantomData)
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
    pub fn try_from_ptr(pointer: *mut T) -> Option<Self> {
        if pointer.is_null() {
            return Some(Self::null());
        }
        Self::from_range(pointer, size_of::<T>())
    }

    pub fn try_from_slice(slice: &mut [T]) -> Option<Self> {
        let size = size_of_val(slice);
        Self::from_range(slice.as_mut_ptr(), size)
    }

    fn from_range(pointer: *mut T, bytes: usize) -> Option<Self> {
        let address = pointer.expose_provenance();
        let last = address.checked_add(bytes.checked_sub(1)?)?;
        if last > u32::MAX as usize || !address.is_multiple_of(align_of::<T>()) {
            return None;
        }
        Some(Self(address as u32, PhantomData))
    }
}

/// A non-empty Rust value at a stable, PE32-addressable location. This does
/// not convert T's layout or give foreign code permission to free it.
pub struct WowBox<'a, T> {
    value: NonNull<T>,
    _lease: Lease<'a>,
    _owns: PhantomData<T>,
}

impl<'a, T> WowBox<'a, T> {
    pub fn new_in(value: T, arena: &'a Arena<'_>) -> Option<Self> {
        let (storage, lease) = arena.reserve(Layout::new::<T>())?;
        let pointer = storage.cast::<T>();
        Ptr32::try_from_ptr(pointer.as_ptr())?;
        // SAFETY: the live lease reserves disjoint storage with T's size and
        // alignment. Initialize it exactly once before exposing references.
        unsafe { pointer.as_ptr().write(value) };
        Some(Self {
            value: pointer,
            _lease: lease,
            _owns: PhantomData,
        })
    }

    /// The address is valid only while the owner lives. Foreign writes must
    /// preserve T's validity and must not overlap any Rust references to T.
    pub fn as_mut_ptr32(&mut self) -> Ptr32<T> {
        // Re-expose the live pointer, never reconstruct a Rust reference from an integer.
        Ptr32::try_from_ptr(self.value.as_ptr()).expect("address checked at construction")
    }
}

impl<T> Deref for WowBox<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: this live owner holds an initialized T.
        unsafe { self.value.as_ref() }
    }
}

impl<T> DerefMut for WowBox<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the exclusive borrow of the owner covers the returned reference.
        unsafe { self.value.as_mut() }
    }
}

impl<T> Drop for WowBox<'_, T> {
    fn drop(&mut self) {
        // SAFETY: only this owner destroys T. The lease is released afterwards.
        unsafe { self.value.as_ptr().drop_in_place() };
    }
}
