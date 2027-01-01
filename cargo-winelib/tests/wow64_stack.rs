//! Exercise the SysV stack switch without requiring Wine or a PE compiler.
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    target_arch = "x86_64",
    target_pointer_width = "64"
))]

#[path = "../../winelib/src/wow64/stack.rs"]
mod stack;

use stack::STATUS_UNSUCCESSFUL;

#[inline(never)]
fn on_app_stack() -> bool {
    stack::contains(&[std::hint::black_box(1)])
}

#[test]
fn nested_switches_restore_the_suspended_frames_and_status() {
    let mut sides = Vec::new();
    let status = stack::run(|| {
        sides.push(on_app_stack());
        let status = stack::on_wine(|| {
            sides.push(on_app_stack());
            let status = stack::on_app(|| {
                sides.push(on_app_stack());
                let status = stack::on_wine(|| {
                    sides.push(on_app_stack());
                    -42
                });
                sides.push(on_app_stack());
                status
            });
            sides.push(on_app_stack());
            status
        });
        sides.push(on_app_stack());
        status
    });
    assert_eq!(status, -42);
    assert_eq!(sides, [true, false, true, false, true, false, true]);
    assert_eq!(stack::on_app(|| 0), STATUS_UNSUCCESSFUL);
    assert_eq!(stack::run(|| 37), 37);
}

#[test]
fn application_mapping_has_two_inaccessible_guards() {
    assert_eq!(
        stack::run(|| {
            let marker = std::hint::black_box(7u8);
            let address = std::ptr::addr_of!(marker).addr();
            #[cfg(target_os = "linux")]
            {
                let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
                let views: Vec<_> = maps
                    .lines()
                    .map(|line| {
                        let mut words = line.split_whitespace();
                        let (start, end) = words.next().unwrap().split_once('-').unwrap();
                        (
                            usize::from_str_radix(start, 16).unwrap(),
                            usize::from_str_radix(end, 16).unwrap(),
                            words.next().unwrap(),
                        )
                    })
                    .collect();
                let i = views
                    .iter()
                    .position(|&(start, end, _)| (start..end).contains(&address))
                    .unwrap();
                let (low, high, access) = views[i];
                assert_eq!((access, high - low), ("rw-p", 8 << 20));
                assert_eq!((views[i - 1].1, views[i - 1].2), (low, "---p"));
                assert_eq!((views[i + 1].0, views[i + 1].2), (high, "---p"));
            }
            #[cfg(target_os = "macos")]
            {
                const VM_REGION_BASIC_INFO_64: i32 = 9;
                const VM_PROT_READ: i32 = 1;
                const VM_PROT_WRITE: i32 = 2;
                unsafe extern "C" {
                    static mach_task_self_: u32;
                    fn mach_vm_region(
                        target_task: u32,
                        address: *mut u64,
                        size: *mut u64,
                        flavor: i32,
                        info: *mut i32,
                        info_cnt: *mut u32,
                        object_name: *mut u32,
                    ) -> i32;
                }
                let query = |probe: u64| -> (std::ops::Range<usize>, i32) {
                    let mut addr = probe;
                    let mut size = 0u64;
                    let mut info = [0i32; 16];
                    let mut count = info.len() as u32;
                    let mut object = 0u32;
                    let kr = unsafe {
                        mach_vm_region(
                            mach_task_self_,
                            &mut addr,
                            &mut size,
                            VM_REGION_BASIC_INFO_64,
                            info.as_mut_ptr(),
                            &mut count,
                            &mut object,
                        )
                    };
                    assert_eq!(kr, 0, "mach_vm_region({probe:#x}) failed: {kr}");
                    let start = addr as usize;
                    let end = start.checked_add(size as usize).unwrap();
                    (start..end, info[0])
                };
                let (stack, prot) = query(address as u64);
                assert!(stack.contains(&address));
                assert_eq!(
                    (
                        prot & (VM_PROT_READ | VM_PROT_WRITE),
                        stack.end - stack.start
                    ),
                    (VM_PROT_READ | VM_PROT_WRITE, 8 << 20)
                );
                let (below, below_prot) = query((stack.start - 1) as u64);
                assert!(below.contains(&(stack.start - 1)) && below_prot == 0);
                let (above, above_prot) = query(stack.end as u64);
                assert!(above.contains(&stack.end) && above_prot == 0);
            }
            0
        }),
        0
    );
}

#[test]
fn rejects_inactive_and_wrong_direction_entries() {
    assert_eq!(stack::on_wine(|| 0), STATUS_UNSUCCESSFUL);
    let mut statuses = Vec::new();
    let status = stack::run(|| {
        statuses.push(stack::run(|| 0));
        statuses.push(stack::on_app(|| 0));
        stack::on_wine(|| {
            statuses.push(stack::on_wine(|| 0));
            0
        })
    });
    assert_eq!(status, 0);
    assert_eq!(statuses, [STATUS_UNSUCCESSFUL; 3]);
}
