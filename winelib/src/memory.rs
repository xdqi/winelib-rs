//! The binding chooses the owner types. Neither pointer width nor the current
//! thread changes the allocator of an existing owner.

use std::sync::OnceLock;

static POLICY: OnceLock<&'static str> = OnceLock::new();

pub(crate) fn install(memory: &str) -> bool {
    install_into(&POLICY, memory)
}

fn install_into(slot: &OnceLock<&'static str>, memory: &str) -> bool {
    let policy = match memory {
        // The no-build-script entry passes native on every host.
        "native" if cfg!(target_arch = "aarch64") => "mixed",
        "native" => "native",
        "mixed" if cfg!(winelib_target = "dual") => "mixed",
        "low31" if cfg!(winelib_target = "dual") => "low31",
        "low32" if cfg!(winelib_target = "dual") => "low32",
        _ => return false,
    };
    *slot.get_or_init(|| policy) == policy
}

/// The application memory policy, or `None` before the generated entry runs.
pub fn policy() -> Option<&'static str> {
    POLICY.get().copied()
}

#[cfg(winelib_target = "dual")]
pub(crate) fn low_limit() -> Option<usize> {
    match policy() {
        Some("low31") => Some(i32::MAX as usize),
        Some("low32") => Some(u32::MAX as usize),
        _ => None,
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn policy_can_only_be_installed_once() {
        for first in ["native", "mixed", "low31", "low32"] {
            let slot = OnceLock::new();
            assert!(!install_into(&slot, "invalid"));
            if cfg!(target_arch = "x86") && first != "native" {
                assert!(!install_into(&slot, first));
                continue;
            }
            let expected = if cfg!(target_arch = "aarch64") && first == "native" {
                "mixed"
            } else {
                first
            };
            assert!(install_into(&slot, first));
            assert!(install_into(&slot, expected));
            for other in ["mixed", "low31", "low32"] {
                assert_eq!(install_into(&slot, other), expected == other);
            }
            assert_eq!(slot.get(), Some(&expected));
        }
    }

    #[test]
    fn capabilities_reject_incompatible_selections() {
        use crate::matches_selection as supports;
        let arm = cfg!(target_arch = "aarch64");
        let x86 = cfg!(target_arch = "x86");
        assert_eq!(supports("i386", "native"), x86);
        assert!(!supports("i386", "low31"));
        assert_eq!(supports("x86_64", "native"), !x86 && !arm);
        assert_eq!(supports("x86_64", "mixed"), arm);
        assert_eq!(supports("aarch64", "mixed"), arm);
        assert!(!supports("aarch64", "native"));
        for target in ["wow64", "dual"] {
            assert_eq!(supports(target, "mixed"), !x86);
            assert!(!supports(target, "native"));
        }
        for memory in ["low31", "low32"] {
            for target in ["x86_64", "dual", "wow64"] {
                assert_eq!(supports(target, memory), !x86);
            }
            assert_eq!(supports("aarch64", memory), arm);
            assert!(!supports("unknown", memory));
        }
        assert!(!supports("dual", "unknown"));
    }
}

#[doc(hidden)]
#[macro_export]
macro_rules! __winelib_native_vec {
    ($value:expr; $count:expr) => {
        $crate::native::__repeat($value, $count)
    };
}

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    target_arch = "aarch64",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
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

        /// Owns a read-only, zero-terminated buffer for a Windows string argument.
        ///
        /// Create `ZString<u16>` with [`wstr`] for UTF-16, or `ZString<u8>`
        /// with [`cstr`] for UTF-8 bytes. Both reject interior NULs and keep
        /// one trailing NUL, even for an empty string. [`Self::len`] excludes it.
        ///
        /// # Why not a raw pointer or `CString`?
        ///
        /// A pointer does not own its storage. `std::ffi::CString` owns bytes,
        /// but does not encode UTF-16 or guarantee a low allocation for PE32.
        /// Call `mem::wstr` or `mem::cstr` through the generated binding so its
        /// backend chooses the allocator. A plain vector could lose its terminator
        /// on mutation, so this owner exposes only read access.
        ///
        /// Keep the owner alive until Windows stops using the pointer. For a
        /// writable output buffer, use `mem::vec!` instead. This is not a BSTR
        /// and must not be freed by the callee.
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

            /// Whether there are no code units before the terminator.
            pub fn is_empty(&self) -> bool {
                self.len() == 0
            }
        }

        /// A nullable, synchronous Windows wide-string input. Pass `&str`,
        /// `None`, or `&mem::wstr(...)` to a generated parameter wrapper.
        pub enum WideParam<'a> {
            /// Encode once for this call, or pass a null pointer.
            Text(Option<&'a str>),
            /// Reuse an already terminated allocation from this backend.
            Borrowed(&'a ZString<u16>),
        }

        impl<'a> From<&'a str> for WideParam<'a> {
            fn from(s: &'a str) -> Self {
                Self::Text(Some(s))
            }
        }

        impl<'a> From<Option<&'a str>> for WideParam<'a> {
            fn from(s: Option<&'a str>) -> Self {
                Self::Text(s)
            }
        }

        impl<'a> From<&'a ZString<u16>> for WideParam<'a> {
            fn from(s: &'a ZString<u16>) -> Self {
                Self::Borrowed(s)
            }
        }

        /// A non-null wide-string argument for a synchronous Windows call.
        pub enum WideInput<'a> {
            /// Encode for the duration of the call.
            Text(&'a str),
            /// Borrow storage prepared by this backend.
            Borrowed(&'a ZString<u16>),
        }
        impl<'a> From<&'a str> for WideInput<'a> {
            fn from(text: &'a str) -> Self {
                Self::Text(text)
            }
        }
        impl<'a> From<&'a ZString<u16>> for WideInput<'a> {
            fn from(text: &'a ZString<u16>) -> Self {
                Self::Borrowed(text)
            }
        }
        impl WideInput<'_> {
            #[doc(hidden)]
            pub fn __with_ptr<R>(self, call: impl FnOnce(*const u16) -> R) -> crate::Result<R> {
                match self {
                    Self::Text(s) => WideParam::from(s),
                    Self::Borrowed(s) => WideParam::from(s),
                }
                .__with_ptr(call)
            }
        }

        impl WideParam<'_> {
            #[doc(hidden)]
            pub fn __with_ptr<R>(self, call: impl FnOnce(*const u16) -> R) -> crate::Result<R> {
                let encoded;
                let ptr = match self {
                    Self::Text(None) => std::ptr::null(),
                    Self::Text(Some(text)) => {
                        encoded = wstr(text)?;
                        encoded.as_ptr()
                    }
                    Self::Borrowed(s) => s.as_ptr(),
                };
                Ok(call(ptr))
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

/// Ordinary Rust owners using the selected global allocator.
///
/// Native application bindings re-export this module as `mem`. Use a
/// terminated string for a read-only argument and a vector for writable
/// output. Empty vectors and zero-sized values need not have addressable
/// storage. A DLL borrows the contents, never the right to free them.
///
/// ```
/// use winelib::native as mem;
/// let text = mem::wstr("A🦀")?;
/// assert_eq!(text.len(), 3); // UTF-16 units, excluding NUL
/// let mut output = mem::vec![0_u16; 256]?;
/// output[0] = 65;
/// assert!(mem::cstr("a\0b").is_err());
/// # Ok::<(), winelib::Error>(())
/// ```
pub mod native {
    /// Allocate `count` clones with `vec![value; count]`, returning a `Result`.
    #[doc(inline)]
    pub use crate::__winelib_native_vec as vec;
    #[doc(no_inline)]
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

    #[cfg(winelib_target = "dual")]
    pub use crate::low::stats::{
        memory_stats_enabled, report_memory_stats, report_memory_stats_if_enabled, MemoryScope,
        MemoryStats,
    };

    owners!();
}

#[cfg(any(
    winelib_target = "wow64",
    winelib_target = "dual",
    target_arch = "aarch64",
    all(doc, not(doctest), feature = "wow64", target_arch = "x86_64")
))]
/// Explicit low-storage owners plus low allocator statistics and reporting.
pub mod wow64 {
    /// Allocate `count` clones in low storage with `vec![value; count]`.
    /// Returns an error if the layout or reservation fails.
    #[doc(inline)]
    pub use crate::__winelib_wow64_vec as vec;
    pub use crate::low::stats::{
        memory_stats_enabled, report_memory_stats, report_memory_stats_if_enabled, MemoryScope,
        MemoryStats,
    };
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

    /// Single value in low storage. Construct with [`new`].
    pub type Box<T> = backend::boxed::Box<T, Wow64Allocator>;
    /// Growable low buffer. Growing it can invalidate a stored guest pointer.
    pub type Vec<T> = backend::vec::Vec<T, Wow64Allocator>;
    /// Explicit name for the WoW64 `Box` when using both kinds of owner.
    pub type Wow64Box<T> = Box<T>;
    /// Explicit name for the WoW64 `Vec` when using both kinds of owner.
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

    #[cfg(any(winelib_target = "wow64", winelib_target = "dual", doc))]
    pub(crate) fn copy_slice<T: Copy>(src: &[T]) -> crate::Result<Vec<T>> {
        let mut values = reserved(src.len())?;
        values.extend_from_slice(src);
        Ok(values)
    }

    owners!();
}
