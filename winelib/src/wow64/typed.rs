//! Typed ownership for the guest pointers emitted by winelib-bindgen.
use super::arena::{Arena, Lease};
use super::guest::Ptr32;
use super::winelib_error::Result;
use std::alloc::Layout;
use std::marker::PhantomData;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;

/// A non-empty Rust value at a stable, PE32-addressable location. This does
/// not convert T's layout or give foreign code permission to free it.
pub struct WowBox<'a, T> {
    value: NonNull<T>,
    _lease: Lease<'a>,
    _owns: PhantomData<T>,
}

impl<'a, T> WowBox<'a, T> {
    pub fn new_in(value: T, arena: &'a Arena<'_>) -> Result<Self> {
        let (storage, lease) = arena.reserve(Layout::new::<T>())?;
        let pointer = storage.cast::<T>();
        Ptr32::try_from_ptr(pointer.as_ptr())?;
        // SAFETY: the live lease reserves disjoint storage with T's size and
        // alignment. Initialize it exactly once before exposing references.
        unsafe { pointer.as_ptr().write(value) };
        Ok(Self {
            value: pointer,
            _lease: lease,
            _owns: PhantomData,
        })
    }

    /// A non-owning address for foreign reads while this owner remains alive.
    pub fn as_ptr32(&self) -> Ptr32<T> {
        // Re-expose the live pointer, never reconstruct a Rust reference from an integer.
        Ptr32::try_from_ptr(self.value.as_ptr()).expect("address checked at construction")
    }

    /// The address is valid only while the owner lives. Foreign writes must
    /// preserve T's validity and must not overlap any Rust references to T.
    pub fn as_mut_ptr32(&mut self) -> Ptr32<T> {
        self.as_ptr32()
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
