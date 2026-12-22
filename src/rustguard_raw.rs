//! Hand written bindings to rustguard.dll's C API (include/rustguard.h of the rustguard-nt release).
//!
//! Only the tunnel, configuration, log and driver functions are bound; the firewall and TP-Lite
//! functions are not used by this crate.
//!
//! Every struct has the same layout on 32- and 64-bit Windows: pointer fields are 8 bytes wide
//! (`RG_PTR` in the header), so they are declared here as `u64` and filled with [`ptr_bits`].

use std::mem::{align_of, size_of};

use windows_sys::core::GUID;
use windows_sys::Win32::Networking::WinSock::{IN6_ADDR, IN_ADDR, SOCKADDR_INET};

pub type DWORD = u32;
pub type BOOL = i32;
pub type LPCWSTR = *const u16;

pub const RG_KEY_LENGTH: usize = 32;

/// Opaque tunnel handle
#[repr(C)]
pub struct RG_TUNNEL {
    _private: [u8; 0],
}

#[repr(C)]
pub struct RG_TUNNEL_PARAMS {
    pub Size: u32,
    pub Reserved: u32,
    pub Name: u64,
    pub TunnelType: u64,
    pub Guid: u64,
}

pub type RG_TUNNEL_STATE = i32;
pub const RG_TUNNEL_STATE_UNKNOWN: RG_TUNNEL_STATE = 0;
pub const RG_TUNNEL_STATE_DOWN: RG_TUNNEL_STATE = 1;
pub const RG_TUNNEL_STATE_UP: RG_TUNNEL_STATE = 2;

#[repr(C)]
pub struct RG_TUNNEL_INFO {
    pub Size: u32,
    pub State: RG_TUNNEL_STATE,
    pub Luid: u64,
    pub Guid: GUID,
}

// RG_CIPHER_SUITE: NordLynx cipher suites, by their value in a handshake initiation; a set of
// them is a bitmask (1 << suite each)
pub const RG_CIPHER_SUITE_CHACHA20_POLY1305: u8 = 0;
pub const RG_CIPHER_SUITE_AEGIS256: u8 = 1;
pub const RG_CIPHER_SUITE_AEGIS256X2: u8 = 2;
pub const RG_CIPHER_SUITE_AEGIS256X4: u8 = 3;
pub const RG_CIPHER_SUITE_NONE: u8 = 0xFF;

#[repr(C)]
#[derive(Clone, Copy)]
pub union RG_PREFIX_ADDRESS {
    pub V4: IN_ADDR,
    pub V6: IN6_ADDR,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RG_PREFIX {
    pub Family: u16,
    pub Length: u8,
    pub Remove: u8,
    pub Address: RG_PREFIX_ADDRESS,
}

pub type RG_CONFIG_FIELDS = u32;
pub const RG_CONFIG_PRIVATE_KEY: RG_CONFIG_FIELDS = 1 << 0;
pub const RG_CONFIG_LISTEN_PORT: RG_CONFIG_FIELDS = 1 << 1;
pub const RG_CONFIG_CIPHER_SUITES: RG_CONFIG_FIELDS = 1 << 2;
pub const RG_CONFIG_PUBLIC_KEY: RG_CONFIG_FIELDS = 1 << 3;

pub type RG_CONFIG_OPTIONS = u32;
pub const RG_CONFIG_REPLACE_PEERS: RG_CONFIG_OPTIONS = 1 << 0;

pub type RG_PEER_FIELDS = u32;
pub const RG_PEER_PRESHARED_KEY: RG_PEER_FIELDS = 1 << 0;
pub const RG_PEER_KEEPALIVE: RG_PEER_FIELDS = 1 << 1;
pub const RG_PEER_ENDPOINT: RG_PEER_FIELDS = 1 << 2;
pub const RG_PEER_CIPHER_SUITE: RG_PEER_FIELDS = 1 << 3;
pub const RG_PEER_CURRENT_CIPHER_SUITE: RG_PEER_FIELDS = 1 << 4;

pub type RG_PEER_OPTIONS = u32;
pub const RG_PEER_REMOVE: RG_PEER_OPTIONS = 1 << 0;
pub const RG_PEER_UPDATE_ONLY: RG_PEER_OPTIONS = 1 << 1;
pub const RG_PEER_REPLACE_PREFIXES: RG_PEER_OPTIONS = 1 << 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RG_PEER_CONFIG {
    pub Fields: RG_PEER_FIELDS,
    pub Options: RG_PEER_OPTIONS,
    pub PublicKey: [u8; RG_KEY_LENGTH],
    pub PresharedKey: [u8; RG_KEY_LENGTH],
    pub KeepaliveSeconds: u16,
    pub CipherSuite: u8,
    pub Reserved: u8,
    pub Endpoint: SOCKADDR_INET,
    pub Prefixes: u64,
    pub PrefixCount: u32,
    pub Reserved2: u32,
}

#[repr(C)]
pub struct RG_CONFIG {
    pub Size: u32,
    pub Fields: RG_CONFIG_FIELDS,
    pub Options: RG_CONFIG_OPTIONS,
    pub ListenPort: u16,
    pub AllowedCipherSuites: u8,
    pub Reserved: u8,
    pub PrivateKey: [u8; RG_KEY_LENGTH],
    pub Peers: u64,
    pub PeerCount: u32,
    pub Reserved2: u32,
}

#[repr(C)]
pub struct RG_PEER_STATUS {
    pub Fields: RG_PEER_FIELDS,
    pub Reserved: u32,
    pub PublicKey: [u8; RG_KEY_LENGTH],
    pub PresharedKey: [u8; RG_KEY_LENGTH],
    pub KeepaliveSeconds: u16,
    pub CipherSuite: u8,
    pub CurrentCipherSuite: u8,
    pub Endpoint: SOCKADDR_INET,
    pub TxBytes: u64,
    pub RxBytes: u64,
    pub LastHandshake: u64,
    pub Prefixes: u64,
    pub PrefixCount: u32,
    pub Reserved2: u32,
}

#[repr(C)]
pub struct RG_STATUS {
    pub Fields: RG_CONFIG_FIELDS,
    pub ListenPort: u16,
    pub AllowedCipherSuites: u8,
    pub SupportedCipherSuites: u8,
    pub PrivateKey: [u8; RG_KEY_LENGTH],
    pub PublicKey: [u8; RG_KEY_LENGTH],
    pub Peers: u64,
    pub PeerCount: u32,
    pub Reserved: u32,
}

pub type RG_LOG_LEVEL = i32;
pub const RG_LOG_INFO: RG_LOG_LEVEL = 0;
pub const RG_LOG_WARNING: RG_LOG_LEVEL = 1;
pub const RG_LOG_ERROR: RG_LOG_LEVEL = 2;

pub type RG_LOG_SINK = Option<
    unsafe extern "system" fn(
        Context: *mut core::ffi::c_void,
        Level: RG_LOG_LEVEL,
        Timestamp: u64,
        Message: LPCWSTR,
    ),
>;

pub type RG_DRIVER_LOG = i32;
pub const RG_DRIVER_LOG_OFF: RG_DRIVER_LOG = 0;
pub const RG_DRIVER_LOG_ON: RG_DRIVER_LOG = 1;
pub const RG_DRIVER_LOG_ON_WITH_INDEX: RG_DRIVER_LOG = 2;

/// Entries in each of the firewall's tables; 0 = libfirewall's default (8192)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RG_FIREWALL_SIZES {
    pub Tcp: u32,
    pub Udp: u32,
    pub Icmp: u32,
    pub Fragments: u32,
}

/// libfirewall's `LibfwCollectTpLiteStatsCallback`. The domain list (`LibfwBlockedDomain`s)
/// and the metrics (`LibfwDnsMetrics`, passed by value: three `u32`s) are libfirewall's types,
/// which this crate leaves to its users.
pub type LibfwCollectTpLiteStatsCallback = unsafe extern "C" fn(
    data: *mut core::ffi::c_void,
    domains: *const core::ffi::c_void,
    num_blocked_domains: usize,
    metrics: LibfwDnsMetrics,
);

/// libfirewall's `LibfwDnsMetrics`, needed by value in the callback type
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LibfwDnsMetrics {
    pub num_requests: u32,
    pub num_responses: u32,
    pub num_cache_hits: u32,
}

// Layouts from rustguard.h, identical on every platform
const _: () = {
    assert!(size_of::<RG_TUNNEL_PARAMS>() == 32);
    assert!(size_of::<RG_TUNNEL_INFO>() == 32);
    assert!(size_of::<RG_PREFIX>() == 20 && align_of::<RG_PREFIX>() == 4);
    assert!(size_of::<SOCKADDR_INET>() == 28);
    assert!(size_of::<RG_PEER_CONFIG>() == 120);
    assert!(size_of::<RG_CONFIG>() == 64);
    assert!(size_of::<RG_PEER_STATUS>() == 144);
    assert!(size_of::<RG_STATUS>() == 88);
    assert!(size_of::<RG_FIREWALL_SIZES>() == 16);
    assert!(size_of::<LibfwDnsMetrics>() == 12);
};

/// Widens a pointer to an `RG_PTR` field
pub fn ptr_bits<T>(ptr: *const T) -> u64 {
    ptr as usize as u64
}

/// Narrows an `RG_PTR` field to a pointer
pub fn bits_ptr<T>(bits: u64) -> *const T {
    bits as usize as *const T
}

/// rustguard.dll, loaded, with the functions this crate uses
pub struct rustguard {
    __library: ::libloading::Library,
    pub RgTunnelCreate: unsafe extern "system" fn(
        Params: *const RG_TUNNEL_PARAMS,
        Tunnel: *mut *mut RG_TUNNEL,
    ) -> DWORD,
    pub RgTunnelOpen:
        unsafe extern "system" fn(Name: LPCWSTR, Tunnel: *mut *mut RG_TUNNEL) -> DWORD,
    pub RgTunnelRelease: unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL),
    pub RgTunnelGetInfo:
        unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL, Info: *mut RG_TUNNEL_INFO) -> DWORD,
    pub RgTunnelSetUp: unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL, Up: BOOL) -> DWORD,
    pub RgTunnelApply:
        unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL, Config: *const RG_CONFIG) -> DWORD,
    pub RgTunnelQuery:
        unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL, Status: *mut *mut RG_STATUS) -> DWORD,
    pub RgStatusFree: unsafe extern "system" fn(Status: *mut RG_STATUS),
    pub RgSetLogSink:
        unsafe extern "system" fn(Sink: RG_LOG_SINK, Context: *mut core::ffi::c_void) -> DWORD,
    pub RgTunnelSetDriverLog:
        unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL, Mode: RG_DRIVER_LOG) -> DWORD,
    pub RgDriverGetVersion: unsafe extern "system" fn(Version: *mut DWORD) -> DWORD,
    pub RgDriverUninstall: unsafe extern "system" fn() -> DWORD,
    /// The firewall's functions: only in a rustguard.dll built with its firewall feature
    pub firewall: Option<RgFirewall>,
}

/// rustguard.dll's firewall and TP-Lite functions (`RG_FIREWALL` in rustguard.h)
#[derive(Clone, Copy)]
pub struct RgFirewall {
    pub RgFirewallSetEnabled: unsafe extern "system" fn(
        Tunnel: *mut RG_TUNNEL,
        Enabled: BOOL,
        Sizes: *const RG_FIREWALL_SIZES,
    ) -> DWORD,
    pub RgFirewallGetEnabled: unsafe extern "system" fn(
        Tunnel: *mut RG_TUNNEL,
        Enabled: *mut BOOL,
        Sizes: *mut RG_FIREWALL_SIZES,
    ) -> DWORD,
    /// `Chain` is a libfirewall `LibfwChainV2`, or null
    pub RgFirewallSetChain:
        unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL, Chain: *const core::ffi::c_void) -> DWORD,
    pub RgFirewallResetPeer:
        unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL, PublicKey: *const u8) -> DWORD,
    pub RgTpLiteStart: unsafe extern "system" fn(
        Tunnel: *mut RG_TUNNEL,
        Config: *const core::ffi::c_char,
        Callback: LibfwCollectTpLiteStatsCallback,
        Context: *mut core::ffi::c_void,
    ) -> DWORD,
    pub RgTpLiteStop: unsafe extern "system" fn(Tunnel: *mut RG_TUNNEL) -> DWORD,
}

impl RgFirewall {
    /// Looks up all the firewall's functions: none if any is missing
    unsafe fn from_library(library: &::libloading::Library) -> Option<Self> {
        Some(Self {
            RgFirewallSetEnabled: *library.get(b"RgFirewallSetEnabled\0").ok()?,
            RgFirewallGetEnabled: *library.get(b"RgFirewallGetEnabled\0").ok()?,
            RgFirewallSetChain: *library.get(b"RgFirewallSetChain\0").ok()?,
            RgFirewallResetPeer: *library.get(b"RgFirewallResetPeer\0").ok()?,
            RgTpLiteStart: *library.get(b"RgTpLiteStart\0").ok()?,
            RgTpLiteStop: *library.get(b"RgTpLiteStop\0").ok()?,
        })
    }
}

impl rustguard {
    /// Loads rustguard.dll from `path`
    pub unsafe fn new<P>(path: P) -> Result<Self, ::libloading::Error>
    where
        P: ::libloading::AsFilename,
    {
        let library = ::libloading::Library::new(path)?;
        Self::from_library(library)
    }

    /// Looks up the functions in an already loaded rustguard.dll
    pub unsafe fn from_library<L>(library: L) -> Result<Self, ::libloading::Error>
    where
        L: Into<::libloading::Library>,
    {
        let __library = library.into();
        Ok(rustguard {
            RgTunnelCreate: *__library.get(b"RgTunnelCreate\0")?,
            RgTunnelOpen: *__library.get(b"RgTunnelOpen\0")?,
            RgTunnelRelease: *__library.get(b"RgTunnelRelease\0")?,
            RgTunnelGetInfo: *__library.get(b"RgTunnelGetInfo\0")?,
            RgTunnelSetUp: *__library.get(b"RgTunnelSetUp\0")?,
            RgTunnelApply: *__library.get(b"RgTunnelApply\0")?,
            RgTunnelQuery: *__library.get(b"RgTunnelQuery\0")?,
            RgStatusFree: *__library.get(b"RgStatusFree\0")?,
            RgSetLogSink: *__library.get(b"RgSetLogSink\0")?,
            RgTunnelSetDriverLog: *__library.get(b"RgTunnelSetDriverLog\0")?,
            RgDriverGetVersion: *__library.get(b"RgDriverGetVersion\0")?,
            RgDriverUninstall: *__library.get(b"RgDriverUninstall\0")?,
            firewall: RgFirewall::from_library(&__library),
            __library,
        })
    }
}
