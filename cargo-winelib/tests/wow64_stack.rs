//! Exercise the SysV stack switch without requiring Wine or a PE compiler.
#![cfg(all(
    target_os = "linux",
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
