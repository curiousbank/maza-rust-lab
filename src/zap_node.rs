//! Process entry for the Rust ZAP daemon. Core owns the native subsystems.
//! Its startup reports whether it reached the point where cleanup is required.
#![no_std]

use core::ffi::{c_char, c_int};

extern "C" {
    fn zap_core_start(argc: c_int, argv: *mut *mut c_char, needs_cleanup: &mut bool) -> bool;
    fn zap_core_shutdown_requested() -> bool;
    fn zap_core_wait_tick();
    fn zap_core_stop();
}

// The C runtime supplies argc/argv and runs native global constructors normally.
#[no_mangle]
pub unsafe extern "C" fn main(argc: c_int, argv: *mut *mut c_char) -> c_int {
    let mut needs_cleanup = false;
    let started = zap_core_start(argc, argv, &mut needs_cleanup);
    if needs_cleanup {
        if started {
            while !zap_core_shutdown_requested() {
                zap_core_wait_tick();
            }
        }
        zap_core_stop();
    }
    if started { 0 } else { 1 }
}
