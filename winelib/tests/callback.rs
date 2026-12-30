#[repr(C)]
struct Snapshot {
    value: u32,
}

#[cfg(target_arch = "x86")]
type Observe = unsafe extern "stdcall" fn(*mut u32, *const Snapshot) -> u32;
#[cfg(target_arch = "x86_64")]
type Observe = unsafe extern "win64" fn(*mut u32, *const Snapshot) -> u32;

// Measure a nested Linux call before any compiler-generated prologue.
#[unsafe(naked)]
unsafe extern "C" fn entry_alignment() -> u32 {
    core::arch::naked_asm!("mov eax, esp", "and eax, 15", "ret");
}

#[winelib_macros::callback]
unsafe fn observe(cookie: *mut u32, snapshot: *const Snapshot) -> u32 {
    unsafe {
        *cookie = entry_alignment();
        (*snapshot).value + 1
    }
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn invoke(
    callback: Observe,
    cookie: *mut u32,
    snapshot: *const Snapshot,
    skew: u32,
) -> u32 {
    core::arch::naked_asm!(
        "push ebp",
        "mov ebp, esp",
        "push esi",
        "and esp, -16",
        "sub esp, [ebp + 20]",
        "mov esi, esp",
        "push dword ptr [ebp + 16]",
        "push dword ptr [ebp + 12]",
        "call [ebp + 8]",
        // The callback must have popped exactly its two arguments.
        "cmp esi, esp",
        "je 2f",
        "mov eax, -1",
        "2:",
        "mov esi, [ebp - 4]",
        "leave",
        "ret",
    );
}

#[test]
#[cfg(target_arch = "x86")]
fn realigns_every_dword_boundary_and_restores_stdcall_stack() {
    let snapshot = Snapshot { value: 41 };
    // Two arguments and the return address consume 12 bytes. With no
    // skew, the callback sees ESP % 16 == 4, as in the PE DLL report.
    for skew in [8, 0, 4, 12] {
        let mut alignment = u32::MAX;
        let result = unsafe { invoke(observe, &mut alignment, &snapshot, skew) };
        assert_eq!(result, 42, "skew={skew}");
        assert_eq!(alignment, 12, "skew={skew}");
    }
}

#[test]
fn handles_no_arguments_and_mixed_width_slots() {
    #[winelib_macros::callback]
    fn empty() {}

    type Counter = u64;
    #[winelib_macros::callback]
    fn combine(tag: u8, value: Counter, delta: i16, scale: f64) -> Counter {
        value + (tag as i32 + delta as i32) as u64 * scale as u64
    }

    empty();
    assert_eq!(combine(11, 1 << 40, -3, 2.0), (1 << 40) + 16);
}

#[test]
#[cfg(target_arch = "x86_64")]
fn uses_win64_for_borrowed_arguments() {
    let callback: Observe = observe;
    let mut alignment = u32::MAX;
    let snapshot = Snapshot { value: 41 };
    assert_eq!(unsafe { callback(&mut alignment, &snapshot) }, 42);
    assert_eq!(alignment, 8);
}
