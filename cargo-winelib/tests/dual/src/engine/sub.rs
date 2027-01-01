use super::api;

pub fn side_probe() -> u32 {
    api::on_win64! {
        let pid = unsafe { api::side::GetCurrentProcessId() };
        assert_ne!(pid, 0);
        return pid;
    }
    api::on_win32! {
        let _tick = unsafe { api::side::GetTickCount() };
        return 32;
    }
    api::on_aarch64! {
        let tid = unsafe { api::side::GetCurrentThreadId() };
        assert_ne!(tid, 0);
        return tid;
    }
}

pub fn label() -> &'static str {
    api::select_abi! {
        win32 => "wow64",
        win64 => "win64",
        aarch64 => "aarch64",
    }
}
