use std::error::Error as _;
use winelib::{Error, Execution, NtStatus, Win32Error};

const INVALID: NtStatus = NtStatus(0xc000000d_u32 as i32);

#[test]
fn diagnostics_keep_code_domains_and_sources() {
    let error = Error::MissingExport {
        name: "visit_v1",
        code: Win32Error(127),
    };
    assert!(error.to_string().contains("visit_v1"));
    assert_eq!(
        error.source().unwrap().downcast_ref(),
        Some(&Win32Error(127))
    );
    let error = Error::InvalidMappingAndRelease(INVALID);
    assert!(error.to_string().contains("0xc000000d"));
    assert_eq!(error.source().unwrap().downcast_ref(), Some(&INVALID));
    assert_eq!(error.execution(), Execution::Unknown);
    let error = Error::Transport(INVALID);
    assert!(error.to_string().contains("0xc000000d"));
    assert_eq!(error.source().unwrap().downcast_ref(), Some(&INVALID));
    assert_eq!(error.execution(), Execution::Unknown);
}

#[cfg(feature = "wow64")]
#[test]
fn execution_requires_a_consistent_tagged_reply() {
    use winelib::wow64::Reply;
    let mut reply = Reply {
        value: 0x8000_0000_1234_5678,
        last_error: 87,
        tag: 42,
        outcome: 3,
        status: INVALID.0,
    };
    let failed = reply.checked(42, true).unwrap_err();
    assert_eq!(
        failed,
        Error::CallbackFailed {
            status: INVALID,
            value: reply.value,
            last_error: 87,
        }
    );
    assert_eq!(failed.execution(), Execution::Returned);
    assert_eq!(
        reply.checked(41, true).unwrap_err(),
        Error::ProtocolMismatch
    );
    assert_eq!(
        reply.checked(42, false).unwrap_err(),
        Error::ProtocolMismatch
    );
    for outcome in [0, 1, 2, 4, u32::MAX] {
        reply.outcome = outcome;
        assert_eq!(
            reply.checked(42, true).unwrap_err(),
            Error::ProtocolMismatch
        );
    }
    for outcome in [1, 2] {
        let mut rejection = Reply {
            tag: 42,
            outcome,
            status: INVALID.0,
            ..Default::default()
        };
        let error = rejection.checked(42, false).unwrap_err();
        assert_eq!(error.execution(), Execution::NotExecuted);
        assert_eq!(
            rejection.checked(41, false).unwrap_err().execution(),
            Execution::Unknown
        );
        for status in [0, -1, 1] {
            rejection.status = status;
            assert_eq!(
                rejection.checked(42, false).unwrap_err(),
                Error::ProtocolMismatch
            );
        }
    }
}
