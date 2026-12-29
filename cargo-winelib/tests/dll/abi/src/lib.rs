#![no_std]

include!("contract.rs");

/// Keep the Windows declarations intact even when Cargo builds us for the host.
pub const ABI: &str = include_str!("contract.rs");
