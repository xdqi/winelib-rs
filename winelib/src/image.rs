//! Revalidate placement at entry, once the effective inclusive ceiling is known.
use core::ffi::c_void;

#[inline(never)]
pub(crate) fn verify(limit: usize) -> bool {
    type Verify = unsafe extern "C" fn(*const c_void, usize) -> libc::c_int;
    // SAFETY: query the dynamic loader about resident objects. Only accept the
    // versioned entry in the main ELF executable, not a declaration supplied by
    // another DSO or a Wine process launched without the early loader. Pass an
    // address in *this* image; the launcher compares its link_map and rechecks
    // every PT_LOAD and staged file, not just its earlier placement result.
    unsafe {
        let entry = libc::dlsym(libc::RTLD_DEFAULT, c"winelib_verify_image_v3".as_ptr());
        #[cfg(target_os = "macos")]
        let phdr = {
            unsafe extern "C" {
                fn _dyld_get_image_header(image_index: u32) -> *const c_void;
            }
            _dyld_get_image_header(0)
        };
        #[cfg(not(target_os = "macos"))]
        let phdr = libc::getauxval(libc::AT_PHDR) as *const c_void;
        let mut owner: libc::Dl_info = core::mem::zeroed();
        let mut main: libc::Dl_info = core::mem::zeroed();
        if entry.is_null()
            || phdr.is_null()
            || libc::dladdr(entry, &mut owner) == 0
            || libc::dladdr(phdr, &mut main) == 0
            || main.dli_fbase != owner.dli_fbase
        {
            return false;
        }
        let check = core::mem::transmute::<*mut c_void, Verify>(entry);
        check(verify as *const c_void, limit) == 1
    }
}
