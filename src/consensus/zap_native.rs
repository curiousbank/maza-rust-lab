//! Native library entry. The ZAP rules use only core and borrow all storage
//! from the caller. Embed one position-independent object in static and shared
//! libraries, without requiring downstream consumers to link a Rust runtime.
#![no_std]

#[path = "zap.rs"]
mod rules;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    extern "C" {
        fn abort() -> !;
    }
    unsafe { abort() }
}
