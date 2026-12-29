//! Linux Winelib application entry points. The WoW64 runtime is opt-in.
pub use winelib_macros::callback;

#[cfg(feature = "wow64")]
pub use winelib_macros::main;
#[cfg(feature = "wow64")]
pub mod wow64;
#[cfg(feature = "wow64")]
pub use wow64::{Arena, Block, Ptr32, Wow64, WowBox};
