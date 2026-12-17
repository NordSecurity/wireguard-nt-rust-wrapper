#![allow(unused_unsafe)]
//In this file we are explicit about unsafe, even in unsafe functions
//Hopefully one day we won't need this

use crate::rustguard_raw;
use std::sync::Arc;

/// A wrapper struct that allows a type to be Send and Sync
pub(crate) struct UnsafeHandle<T>(pub T);

/// We never read from the pointer. It only serves as a handle we pass to the kernel or C code
/// (where locks are used internally)
unsafe impl<T> Send for UnsafeHandle<T> {}
unsafe impl<T> Sync for UnsafeHandle<T> {}

/// Returns the major and minor version of the rustguard driver, or 0 if none is loaded
pub fn get_running_driver_version(wireguard: &Arc<rustguard_raw::rustguard>) -> u32 {
    let mut version = 0;
    match unsafe { (wireguard.RgDriverGetVersion)(&mut version) } {
        0 => version,
        _ => 0,
    }
}
