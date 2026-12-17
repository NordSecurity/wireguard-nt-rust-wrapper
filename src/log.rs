use crate::{rustguard_raw, wireguard_nt_raw};
use tracing::{debug, error, warn};
use widestring::U16CStr;

use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

/// The callback given to [`set_logger`], called by [`log_sink`]
static LOGGER: AtomicPtr<()> = AtomicPtr::new(std::ptr::null_mut());

/// rustguard's log sink, forwarding to the callback given to [`set_logger`]. The log levels have
/// the same values as wireguard's.
unsafe extern "system" fn log_sink(
    _context: *mut core::ffi::c_void,
    level: rustguard_raw::RG_LOG_LEVEL,
    timestamp: u64,
    message: rustguard_raw::LPCWSTR,
) {
    let logger = LOGGER.load(Ordering::Acquire);
    if !logger.is_null() {
        //SAFETY: LOGGER only ever holds a WIREGUARD_LOGGER_CALLBACK function, stored by set_logger
        let logger = unsafe {
            std::mem::transmute::<
                *mut (),
                unsafe extern "C" fn(wireguard_nt_raw::WIREGUARD_LOGGER_LEVEL, u64, *const u16),
            >(logger)
        };
        unsafe { logger(level, timestamp, message) };
    }
}

/// Sets the logger wireguard will use when logging. Maps to the RgSetLogSink C function
pub fn set_logger(wireguard: &crate::Wireguard, f: wireguard_nt_raw::WIREGUARD_LOGGER_CALLBACK) {
    match f {
        Some(f) => {
            LOGGER.store(f as *mut (), Ordering::Release);
            unsafe { (wireguard.RgSetLogSink)(Some(log_sink), std::ptr::null_mut()) };
        }
        None => {
            unsafe { (wireguard.RgSetLogSink)(None, std::ptr::null_mut()) };
            LOGGER.store(std::ptr::null_mut(), Ordering::Release);
        }
    }
}

/// What level of logging this adapter is using
pub enum AdapterLoggingLevel {
    /// No messages are logged
    Off,

    /// All messages are logged
    On,

    /// All messaged are logged and the adapter id prefixes the log message
    OnWithPrefix,
}

static SET_LOGGER: AtomicBool = AtomicBool::new(false);

/// The logger that is active by default. Logs messages to the log crate
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub extern "C" fn default_logger(
    level: wireguard_nt_raw::WIREGUARD_LOGGER_LEVEL,
    _timestamp: wireguard_nt_raw::DWORD64,
    message: *const wireguard_nt_raw::WCHAR,
) {
    if message.is_null() {
        return;
    }
    //WireGuard will always give us a valid UTF16 null terminated string
    let msg = unsafe { U16CStr::from_ptr_str(message) };
    let utf8_msg = msg.to_string_lossy();
    match level {
        wireguard_nt_raw::WIREGUARD_LOGGER_LEVEL_WIREGUARD_LOG_INFO => {
            debug!("wireguard: {}", utf8_msg)
        }
        wireguard_nt_raw::WIREGUARD_LOGGER_LEVEL_WIREGUARD_LOG_WARN => {
            warn!("wireguard: {}", utf8_msg)
        }
        wireguard_nt_raw::WIREGUARD_LOGGER_LEVEL_WIREGUARD_LOG_ERR => {
            error!("wireguard: {}", utf8_msg)
        }
        _ => error!("wireguard: {} (with invalid log level {})", utf8_msg, level),
    }
}

pub(crate) fn set_default_logger_if_unset(wireguard: &crate::Wireguard) {
    if !SET_LOGGER.load(Ordering::Relaxed) {
        set_logger(wireguard, Some(default_logger));
        SET_LOGGER.store(true, Ordering::Relaxed);
    }
}
