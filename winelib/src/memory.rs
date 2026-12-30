//! The binding chooses the owner types. Neither pointer width nor the current
//! thread changes the allocator of an existing owner.

#[doc(hidden)]
#[macro_export]
macro_rules! __winelib_native_vec {
    ($value:expr; $count:expr) => {
        $crate::native::__repeat($value, $count)
    };
}

#[cfg(winelib_target = "wow64")]
#[doc(hidden)]
#[macro_export]
macro_rules! __winelib_wow64_vec {
    ($value:expr; $count:expr) => {
        $crate::wow64::__repeat($value, $count)
    };
}

// Keep the operations identical without exposing an allocator bound (unstable
// on std) to the caller. All storage is reserved before cloning or encoding.
macro_rules! owners {
    () => {
        fn reserved<T>(count: usize) -> crate::Result<Vec<T>> {
            std::alloc::Layout::array::<T>(count).map_err(|_| crate::Error::InvalidLayout)?;
            let mut values = empty();
            values
                .try_reserve_exact(count)
                .map_err(|_| crate::Error::AllocationFailed)?;
            Ok(values)
        }

        #[doc(hidden)]
        pub fn __repeat<T: Clone>(value: T, count: usize) -> crate::Result<Vec<T>> {
            let mut values = reserved(count)?;
            values.resize(count, value);
            Ok(values)
        }

        /// An immutable, NUL-terminated string. `len` excludes the terminator.
        #[derive(Debug)]
        pub struct ZString<T>(Vec<T>);

        impl<T> ZString<T> {
            /// The first code unit, or the readable terminator if empty.
            pub fn as_ptr(&self) -> *const T {
                self.0.as_ptr()
            }

            /// The number of UTF-16 code units or UTF-8 bytes, excluding NUL.
            pub fn len(&self) -> usize {
                self.0.len() - 1
            }

            pub fn is_empty(&self) -> bool {
                self.len() == 0
            }
        }

        fn terminated<T: Default>(
            count: usize,
            units: impl Iterator<Item = T>,
        ) -> crate::Result<ZString<T>> {
            let mut values = reserved(count.checked_add(1).ok_or(crate::Error::InvalidLayout)?)?;
            for unit in units {
                values.push(unit);
            }
            values.push(T::default());
            Ok(ZString(values))
        }

        /// Encode as UTF-16, rejecting interior NULs and appending one NUL.
        pub fn wstr(text: &str) -> crate::Result<ZString<u16>> {
            if text.contains('\0') {
                return Err(crate::Error::InteriorNul);
            }
            terminated(text.encode_utf16().count(), text.encode_utf16())
        }

        /// Keep the UTF-8 bytes, rejecting interior NULs and appending one NUL.
        /// This does not convert to a Windows ANSI code page.
        pub fn cstr(text: &str) -> crate::Result<ZString<u8>> {
            if text.contains('\0') {
                return Err(crate::Error::InteriorNul);
            }
            terminated(text.len(), text.bytes())
        }
    };
}

/// Ordinary Rust owners using the selected global allocator. Empty vectors
/// and zero-sized values need not have addressable storage.
pub mod native {
    pub use crate::__winelib_native_vec as vec;
    pub use std::{boxed::Box, vec::Vec};

    /// Move a value into a standard box without invoking the OOM handler.
    pub fn new<T>(value: T) -> crate::Result<Box<T>> {
        let layout = std::alloc::Layout::new::<T>();
        if layout.size() == 0 {
            return Ok(Box::new(value));
        }
        // SAFETY: use the global allocator and exactly Box<T>'s layout. The
        // value remains owned by this frame on allocation failure. On success
        // initialize it once, then transfer both value and allocation to Box.
        unsafe {
            let storage = std::alloc::alloc(layout).cast::<T>();
            if storage.is_null() {
                return Err(crate::Error::AllocationFailed);
            }
            storage.write(value);
            Ok(Box::from_raw(storage))
        }
    }

    fn empty<T>() -> Vec<T> {
        Vec::new()
    }

    owners!();
}

#[cfg(winelib_target = "wow64")]
pub mod wow64 {
    pub use crate::__winelib_wow64_vec as vec;
    use std::{alloc::Layout, ptr::NonNull};

    #[cfg(not(winelib_nightly))]
    use allocator_api2 as backend;
    use backend::alloc::{AllocError, Allocator};
    #[cfg(winelib_nightly)]
    use std as backend;

    /// Explicit low storage, including on ordinary Linux workers. The process
    /// allocator must already be initialized for non-empty allocations.
    #[derive(Clone, Copy, Debug, Default)]
    pub struct Wow64Allocator;

    pub type Box<T> = backend::boxed::Box<T, Wow64Allocator>;
    pub type Vec<T> = backend::vec::Vec<T, Wow64Allocator>;
    pub type Wow64Box<T> = Box<T>;
    pub type Wow64Vec<T> = Vec<T>;

    // SAFETY: the allocator has process lifetime and no thread affinity. The
    // returned extent is exactly the requested size. Both Allocator APIs'
    // default grow, grow_zeroed and shrink allocate via this same allocator,
    // then copy before freeing, even when changing alignment or crossing zero.
    unsafe impl Allocator for Wow64Allocator {
        fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
            block(layout, false)
        }

        fn allocate_zeroed(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
            block(layout, true)
        }

        unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
            if layout.size() != 0 {
                // SAFETY: nonempty allocations all came from low::allocate.
                unsafe { crate::low::deallocate(ptr.as_ptr(), layout) };
            }
        }
    }

    fn block(layout: Layout, zeroed: bool) -> Result<NonNull<[u8]>, AllocError> {
        let ptr = if layout.size() == 0 {
            std::ptr::without_provenance_mut(layout.align())
        } else {
            crate::low::allocate(layout, zeroed)
        };
        Ok(NonNull::slice_from_raw_parts(
            NonNull::new(ptr).ok_or(AllocError)?,
            layout.size(),
        ))
    }

    /// Move just this value into low storage, not its pointees.
    pub fn new<T>(value: T) -> crate::Result<Box<T>> {
        Box::try_new_in(value, Wow64Allocator).map_err(|_| crate::Error::AllocationFailed)
    }

    fn empty<T>() -> Vec<T> {
        Vec::new_in(Wow64Allocator)
    }

    owners!();
}
