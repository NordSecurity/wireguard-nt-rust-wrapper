use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use widestring::U16CString;
use windows_sys::Win32::{
    Foundation::{
        ERROR_CALL_NOT_IMPLEMENTED, ERROR_INVALID_STATE, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS,
    },
    NetworkManagement::{
        IpHelper::{
            CreateIpForwardEntry2, CreateUnicastIpAddressEntry, GetIpInterfaceEntry,
            InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
            SetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
        },
        Ndis,
    },
    Networking::{
        WinSock::{IpDadStatePreferred, AF_INET, AF_INET6, SOCKADDR_INET},
        WinSock::{IN6_ADDR, IN_ADDR},
    },
};

use crate::log::AdapterLoggingLevel;
use crate::rustguard_raw::{self, *};
use crate::util::UnsafeHandle;
use crate::wireguard_nt_raw::{WIREGUARD_INTERFACE_FLAG, WIREGUARD_PEER_FLAG};
use crate::{Error, Result, Wireguard};
use std::ffi::{c_void, CStr};

pub use crate::rustguard_raw::{
    LibfwCollectTpLiteStatsCallback, LibfwDnsMetrics, RG_FIREWALL_SIZES as FirewallSizes,
};

/// Representation of a wireGuard adapter with safe idiomatic bindings to the functionality provided by
/// the Rg* C functions of rustguard.dll.
///
/// The [`Adapter::create`] and [`Adapter::open`] functions serve as the entry point to using
/// wireguard functionality
use wireguard_uapi::{get, xplatform::cipher::Cipher, xplatform::set};

/// `Adapter` holds the `RG_TUNNEL` handle and it's related functionality via `rustguard` wrapper
pub struct Adapter {
    /// RG_TUNNEL
    adapter: UnsafeHandle<*mut RG_TUNNEL>,
    /// rustguard wrapper
    wireguard: Arc<rustguard_raw::rustguard>,
}

/// Representation of a WireGuard peer when setting the config
#[derive(Clone)]
pub struct SetPeer {
    /// The peer's public key
    pub public_key: Option<[u8; 32]>,

    /// A preshared key used to symmetrically encrypt data with this peer
    pub preshared_key: Option<[u8; 32]>,

    /// How often to send a keep alive packet to prevent NATs from blocking UDP packets
    ///
    /// Set to None if no keep alive behavior is wanted
    pub keep_alive: Option<u16>,

    /// The address this peer is reachable from using UDP across the internet
    pub endpoint: SocketAddr,

    /// The set of [`IpNet`]'s that dictate what packets are allowed to be sent of received from
    /// this peer
    pub allowed_ips: Vec<IpNet>,
}

pub type RebootRequired = bool;

/// The data required when setting the config for an interface
pub struct SetInterface {
    /// The port this interface should listen on.
    /// The default 51820 is used if this is set to `None`
    pub listen_port: Option<u16>,

    /// The public key of this interface.
    /// If this is `None`, the public key is generated from the private key
    ///
    /// rustguard always derives the public key from the private key, so this is ignored
    pub public_key: Option<[u8; 32]>,

    /// The private key of this interface
    pub private_key: Option<[u8; 32]>,

    /// The peers that this interface is allowed to communicate with
    pub peers: Vec<SetPeer>,
}

fn encode_name(name: &str) -> Result<U16CString> {
    let utf16 = U16CString::from_str(name)?;
    let max = crate::MAX_NAME;
    if utf16.len() >= max {
        //max_characters is the maximum number of characters including the null terminator. And .len() measures the
        //number of characters (excluding the null terminator). Therefore, we can hold a string with
        //max_characters - 1 because the null terminator sits in the last element. A string
        //of length max_characters needs max_characters + 1 to store the null terminator so the >=
        //check holds
        Err(Error::NameTooLarge)
    } else {
        Ok(utf16)
    }
}

/// Contains information about a single existing adapter
pub struct EnumeratedAdapter {
    /// The name of the adapter
    pub name: String,
}

fn win_error(context: &str, error_code: u32) -> Result<()> {
    let e = std::io::Error::from_raw_os_error(error_code as i32);
    Err(Error::Windows(context.to_string(), e))
}

/// Rg* functions return a Win32 error code instead of setting the last error
fn rg_result(error_code: DWORD) -> Result<()> {
    match error_code {
        ERROR_SUCCESS => Ok(()),
        e => Err(Error::Driver(std::io::Error::from_raw_os_error(e as i32))),
    }
}

pub const WIREGUARD_STATE_DOWN: i32 = 0;
pub const WIREGUARD_STATE_UP: i32 = 1;

bitflags::bitflags! {
    struct InterfaceFlags: i32 {
        const HAS_PUBLIC_KEY =  1 << 0;
        const HAS_PRIVATE_KEY = 1 << 1;
        const HAS_LISTEN_PORT = 1 << 2;
        const REPLACE_PEERS =  1 << 3;
    }
}

bitflags::bitflags! {
    struct PeerFlags: i32 {
        const HAS_PUBLIC_KEY =  1 << 0;
        const HAS_PRESHARED_KEY = 1 << 1;
        const HAS_PERSISTENT_KEEPALIVE = 1 << 2;
        const HAS_ENDPOINT = 1 << 3;
        const REPLACE_ALLOWED_IPS = 1 << 5;
        const REMOVE = 1 << 6;
        const UPDATE = 1 << 7;
    }
}

fn to_sockaddr_inet(endpoint: &SocketAddr) -> SOCKADDR_INET {
    // Safety: the zero bit pattern is a valid SOCKADDR_INET
    let mut sockaddr: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match endpoint {
        SocketAddr::V4(v4) => unsafe {
            sockaddr.Ipv4.sin_family = AF_INET;
            //Make sure to put the port in network byte order
            sockaddr.Ipv4.sin_port = u16::from_ne_bytes(v4.port().to_be_bytes());
            sockaddr.Ipv4.sin_addr = std::mem::transmute::<[u8; 4], IN_ADDR>(v4.ip().octets());
        },
        SocketAddr::V6(v6) => unsafe {
            sockaddr.Ipv6.sin6_family = AF_INET6;
            sockaddr.Ipv6.sin6_port = u16::from_ne_bytes(v6.port().to_be_bytes());
            sockaddr.Ipv6.sin6_flowinfo = v6.flowinfo();
            sockaddr.Ipv6.sin6_addr = std::mem::transmute::<[u8; 16], IN6_ADDR>(v6.ip().octets());
            sockaddr.Ipv6.Anonymous.sin6_scope_id = v6.scope_id();
        },
    }
    sockaddr
}

fn from_sockaddr_inet(sockaddr: &SOCKADDR_INET) -> Option<SocketAddr> {
    // Safety: si_family is valid for every SOCKADDR_INET, and selects which of the others is
    unsafe {
        match sockaddr.si_family {
            AF_INET => {
                let octets = std::mem::transmute::<IN_ADDR, [u8; 4]>(sockaddr.Ipv4.sin_addr);
                let port = u16::from_be(sockaddr.Ipv4.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::from(octets),
                    port,
                )))
            }
            AF_INET6 => {
                let octets = sockaddr.Ipv6.sin6_addr.u.Byte;
                let port = u16::from_be(sockaddr.Ipv6.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(octets),
                    port,
                    sockaddr.Ipv6.sin6_flowinfo,
                    sockaddr.Ipv6.Anonymous.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }
}

fn to_prefix(ip: &IpNet) -> RG_PREFIX {
    match ip {
        IpNet::V4(v4) => RG_PREFIX {
            Family: AF_INET,
            Length: v4.prefix_len(),
            Remove: 0,
            Address: RG_PREFIX_ADDRESS {
                V4: unsafe { std::mem::transmute::<[u8; 4], IN_ADDR>(v4.addr().octets()) },
            },
        },
        IpNet::V6(v6) => RG_PREFIX {
            Family: AF_INET6,
            Length: v6.prefix_len(),
            Remove: 0,
            Address: RG_PREFIX_ADDRESS {
                V6: unsafe { std::mem::transmute::<[u8; 16], IN6_ADDR>(v6.addr().octets()) },
            },
        },
    }
}

fn from_prefix(prefix: &RG_PREFIX) -> IpNet {
    // Safety: Family selects the union field RgTunnelQuery set
    match prefix.Family {
        AF_INET => {
            let octets = unsafe { std::mem::transmute::<IN_ADDR, [u8; 4]>(prefix.Address.V4) };
            IpNet::V4(Ipv4Net::new(Ipv4Addr::from(octets), prefix.Length).expect("prefix is valid"))
        }
        AF_INET6 => {
            let octets = unsafe { prefix.Address.V6.u.Byte };
            IpNet::V6(Ipv6Net::new(Ipv6Addr::from(octets), prefix.Length).expect("prefix is valid"))
        }
        family => panic!("Illegal address family {}", family),
    }
}

fn new_peer_config(public_key: &[u8; 32]) -> RG_PEER_CONFIG {
    // Safety: the zero bit pattern is a valid RG_PEER_CONFIG, and zero is what the Reserved
    // fields must be
    let mut peer: RG_PEER_CONFIG = unsafe { std::mem::zeroed() };
    peer.PublicKey = *public_key;
    peer.CipherSuite = RG_CIPHER_SUITE_NONE;
    peer
}

fn cipher_suite(cipher: &Cipher) -> u8 {
    match cipher {
        Cipher::Chacha20Poly1305 => RG_CIPHER_SUITE_CHACHA20_POLY1305,
        Cipher::Aegis256 => RG_CIPHER_SUITE_AEGIS256,
        Cipher::Aegis256x2 => RG_CIPHER_SUITE_AEGIS256X2,
        Cipher::Aegis256x4 => RG_CIPHER_SUITE_AEGIS256X4,
    }
}

fn cipher_from_suite(suite: u8) -> Option<Cipher> {
    match suite {
        RG_CIPHER_SUITE_CHACHA20_POLY1305 => Some(Cipher::Chacha20Poly1305),
        RG_CIPHER_SUITE_AEGIS256 => Some(Cipher::Aegis256),
        RG_CIPHER_SUITE_AEGIS256X2 => Some(Cipher::Aegis256x2),
        RG_CIPHER_SUITE_AEGIS256X4 => Some(Cipher::Aegis256x4),
        _ => None,
    }
}

/// The suite to initiate with, out of the ones a peer supports: AEGIS over ChaCha20-Poly1305, and
/// of AEGIS the most parallel one
fn preferred_cipher_suite(ciphers: &[Cipher]) -> Option<u8> {
    ciphers.iter().map(cipher_suite).max()
}

/// A peer and the prefixes its RG_PEER_CONFIG points to
struct PeerConfig {
    peer: RG_PEER_CONFIG,
    prefixes: Vec<RG_PREFIX>,
}

/// A status from RgTunnelQuery, freed with RgStatusFree when dropped
struct Status<'a> {
    status: *mut RG_STATUS,
    wireguard: &'a rustguard_raw::rustguard,
}

impl Status<'_> {
    fn status(&self) -> &RG_STATUS {
        // Safety: RgTunnelQuery succeeded, so status points to a valid RG_STATUS
        unsafe { &*self.status }
    }

    fn peers(&self) -> &[RG_PEER_STATUS] {
        let status = self.status();
        if status.PeerCount == 0 {
            return &[];
        }
        // Safety: RgTunnelQuery reports PeerCount peers at Peers, living as long as the status
        unsafe {
            std::slice::from_raw_parts(
                bits_ptr::<RG_PEER_STATUS>(status.Peers),
                status.PeerCount as usize,
            )
        }
    }
}

fn prefixes(peer: &RG_PEER_STATUS) -> &[RG_PREFIX] {
    if peer.PrefixCount == 0 {
        return &[];
    }
    // Safety: RgTunnelQuery reports PrefixCount prefixes at Prefixes, living as long as the status
    unsafe {
        std::slice::from_raw_parts(
            bits_ptr::<RG_PREFIX>(peer.Prefixes),
            peer.PrefixCount as usize,
        )
    }
}

impl Drop for Status<'_> {
    fn drop(&mut self) {
        unsafe { (self.wireguard.RgStatusFree)(self.status) };
    }
}

impl Adapter {
    /// Creates a new wireguard adapter inside the pool `pool` with name `name`
    ///
    /// Optionally a GUID can be specified that will become the GUID of this adapter once created.
    ///
    /// rustguard has no pools: `pool` becomes the tunnel type, as with wireguard-nt
    pub fn create(
        wireguard: &Wireguard,
        pool: &str,
        name: &str,
        guid: Option<u128>,
    ) -> Result<Adapter> {
        let pool_utf16 = encode_name(pool)?;
        let name_utf16 = encode_name(name)?;

        let guid = guid.unwrap_or_else(|| {
            let mut guid_bytes = [0u8; 16];
            getrandom::fill(&mut guid_bytes).expect("Failed to generate random bytes for guid");
            u128::from_ne_bytes(guid_bytes)
        });
        //SAFETY: guid is a unique integer so transmuting either all zeroes or the user's preferred
        //guid to the WinAPI guid type is safe and will allow the Windows kernel to see our GUID.
        //Transmuted the same way as for wireguard-nt, so that adapters keep their GUID.
        let guid_struct = unsafe { std::mem::transmute::<u128, windows_sys::core::GUID>(guid) };

        crate::log::set_default_logger_if_unset(wireguard);

        let params = RG_TUNNEL_PARAMS {
            Size: std::mem::size_of::<RG_TUNNEL_PARAMS>() as u32,
            Reserved: 0,
            Name: ptr_bits(name_utf16.as_ptr()),
            TunnelType: ptr_bits(pool_utf16.as_ptr()),
            Guid: ptr_bits(&guid_struct as *const windows_sys::core::GUID),
        };
        let mut tunnel = ptr::null_mut();

        //SAFETY: the function is loaded from the rustguard dll properly, we are providing valid
        //pointers, and all the strings are correct null terminated UTF-16. This safety rationale
        //applies for all Rg* functions below
        rg_result(unsafe { (wireguard.RgTunnelCreate)(&params, &mut tunnel) })?;

        Ok(Self {
            adapter: UnsafeHandle(tunnel),
            wireguard: Arc::clone(&wireguard.0),
        })
    }

    /// Attempts to open an existing wireguard with name `name`.
    pub fn open(wireguard: &Wireguard, name: &str) -> Result<Adapter> {
        let name_utf16 = encode_name(name)?;

        crate::log::set_default_logger_if_unset(wireguard);

        let mut tunnel = ptr::null_mut();
        rg_result(unsafe { (wireguard.RgTunnelOpen)(name_utf16.as_ptr(), &mut tunnel) })?;

        Ok(Adapter {
            adapter: UnsafeHandle(tunnel),
            wireguard: Arc::clone(&wireguard.0),
        })
    }

    /// Applies a configuration change with RgTunnelApply
    fn apply(
        &self,
        fields: RG_CONFIG_FIELDS,
        options: RG_CONFIG_OPTIONS,
        listen_port: u16,
        private_key: [u8; 32],
        allowed_cipher_suites: u8,
        mut peers: Vec<PeerConfig>,
    ) -> Result<()> {
        // `peers` is not touched again, so the prefixes stay where these pointers point
        let peer_configs: Vec<RG_PEER_CONFIG> = peers
            .iter_mut()
            .map(|p| {
                p.peer.Prefixes = ptr_bits(p.prefixes.as_ptr());
                p.peer.PrefixCount = p.prefixes.len() as u32;
                p.peer
            })
            .collect();

        let config = RG_CONFIG {
            Size: std::mem::size_of::<RG_CONFIG>() as u32,
            Fields: fields,
            Options: options,
            ListenPort: listen_port,
            AllowedCipherSuites: allowed_cipher_suites,
            Reserved: 0,
            PrivateKey: private_key,
            Peers: ptr_bits(peer_configs.as_ptr()),
            PeerCount: peer_configs.len() as u32,
            Reserved2: 0,
        };

        rg_result(unsafe { (self.wireguard.RgTunnelApply)(self.adapter.0, &config) })
    }

    /// Reports the tunnel's configuration and counters with RgTunnelQuery
    fn query(&self) -> Result<Status<'_>> {
        let mut status = ptr::null_mut();
        rg_result(unsafe { (self.wireguard.RgTunnelQuery)(self.adapter.0, &mut status) })?;
        Ok(Status {
            status,
            wireguard: &self.wireguard,
        })
    }

    /// Reports the tunnel's LUID, network GUID and state with RgTunnelGetInfo
    fn info(&self) -> Result<RG_TUNNEL_INFO> {
        // Safety: the zero bit pattern is a valid RG_TUNNEL_INFO
        let mut info: RG_TUNNEL_INFO = unsafe { std::mem::zeroed() };
        info.Size = std::mem::size_of::<RG_TUNNEL_INFO>() as u32;
        rg_result(unsafe { (self.wireguard.RgTunnelGetInfo)(self.adapter.0, &mut info) })?;
        Ok(info)
    }

    /// Sets the wireguard configuration of this adapter using xplatform structures
    ///
    ///
    /// This is reimplementation of wg-nt-wrapper set_config() function with
    /// return type that is compatible with telio::Adapter type.
    pub fn set_config_uapi(&self, config: &set::Device) -> Result<()> {
        let mut fields = 0;
        let mut options = 0;
        let mut private_key = [0u8; 32];
        let mut listen_port = 0;

        if let Some(replace_peers) = config.replace_peers {
            if replace_peers {
                options |= RG_CONFIG_REPLACE_PEERS;
            }
        }

        if let Some(key) = &config.private_key {
            fields |= RG_CONFIG_PRIVATE_KEY;
            private_key.copy_from_slice(key.as_ref());
        }

        if let Some(port) = config.listen_port {
            fields |= RG_CONFIG_LISTEN_PORT;
            listen_port = port;
        }

        // The tunnel accepts and initiates only with the suites it allows: allow the ones of every
        // peer that has some (the driver always adds ChaCha20-Poly1305)
        let mut allowed_cipher_suites = 0u8;
        for ciphers in config
            .peers
            .iter()
            .filter_map(|p| p.supported_ciphers.as_ref())
        {
            for cipher in ciphers {
                allowed_cipher_suites |= 1 << cipher_suite(cipher);
            }
        }
        if allowed_cipher_suites != 0 {
            fields |= RG_CONFIG_CIPHER_SUITES;
        }

        let peers = config
            .peers
            .iter()
            .map(|peer| {
                let mut rg_peer = new_peer_config(&peer.public_key);

                if let Some(suite) = peer
                    .supported_ciphers
                    .as_deref()
                    .and_then(preferred_cipher_suite)
                {
                    rg_peer.Fields |= RG_PEER_CIPHER_SUITE;
                    rg_peer.CipherSuite = suite;
                }

                if let Some(preshared_key) = &peer.preshared_key {
                    rg_peer.Fields |= RG_PEER_PRESHARED_KEY;
                    rg_peer.PresharedKey.copy_from_slice(preshared_key.as_ref());
                }

                if let Some(keep_alive) = peer.persistent_keepalive_interval {
                    rg_peer.Fields |= RG_PEER_KEEPALIVE;
                    rg_peer.KeepaliveSeconds = keep_alive;
                }

                if let Some(endpoint) = peer.endpoint {
                    rg_peer.Fields |= RG_PEER_ENDPOINT;
                    rg_peer.Endpoint = to_sockaddr_inet(&endpoint);
                }

                if let Some(true) = peer.update_only {
                    rg_peer.Options |= RG_PEER_UPDATE_ONLY;
                }

                if let Some(true) = peer.remove {
                    rg_peer.Options |= RG_PEER_REMOVE;
                }

                if let Some(true) = peer.replace_allowed_ips {
                    rg_peer.Options |= RG_PEER_REPLACE_PREFIXES;
                }

                let prefixes = peer
                    .allowed_ips
                    .iter()
                    .filter_map(|ip| IpNet::new(ip.ipaddr, ip.cidr_mask).ok())
                    .map(|ip| to_prefix(&ip))
                    .collect();

                PeerConfig {
                    peer: rg_peer,
                    prefixes,
                }
            })
            .collect();

        self.apply(
            fields,
            options,
            listen_port,
            private_key,
            allowed_cipher_suites,
            peers,
        )
    }

    /// Sets the wireguard configuration of this adapter
    pub fn set_config(&self, config: &SetInterface) -> Result<()> {
        let mut fields = 0;
        let mut private_key = [0u8; 32];
        let mut listen_port = 0;

        if let Some(key) = &config.private_key {
            fields |= RG_CONFIG_PRIVATE_KEY;
            private_key = *key;
        }

        if let Some(port) = config.listen_port {
            fields |= RG_CONFIG_LISTEN_PORT;
            listen_port = port;
        }

        let peers = config
            .peers
            .iter()
            .map(|peer| {
                let mut rg_peer = new_peer_config(&peer.public_key.unwrap_or_default());

                rg_peer.Fields |= RG_PEER_ENDPOINT;
                rg_peer.Endpoint = to_sockaddr_inet(&peer.endpoint);

                if let Some(preshared_key) = &peer.preshared_key {
                    rg_peer.Fields |= RG_PEER_PRESHARED_KEY;
                    rg_peer.PresharedKey = *preshared_key;
                }
                if let Some(keep_alive) = peer.keep_alive {
                    rg_peer.Fields |= RG_PEER_KEEPALIVE;
                    rg_peer.KeepaliveSeconds = keep_alive;
                }

                PeerConfig {
                    peer: rg_peer,
                    prefixes: peer.allowed_ips.iter().map(to_prefix).collect(),
                }
            })
            .collect();

        self.apply(
            fields,
            RG_CONFIG_REPLACE_PEERS,
            listen_port,
            private_key,
            0,
            peers,
        )
    }

    /// Assigns this adapter an ip address and adds route(s) so that packets sent
    /// within the `interface_addr` ipnet will be sent across the WireGuard VPN
    pub fn set_default_route(
        &self,
        interface_addrs: &[IpNet],
        config: &SetInterface,
    ) -> Result<()> {
        // Set the route with metric = 0 (highest priority / default)
        self.set_route_with_metric(interface_addrs, config, 0)
    }

    /// Assigns this adapter an ip address and adds route(s) so that packets sent
    /// within the `interface_addr` ipnet will be sent across the WireGuard VPN
    /// if no route with lower metric (higher priority) is found
    pub fn set_route_with_metric(
        &self,
        interface_addrs: &[IpNet],
        config: &SetInterface,
        metric: u32,
    ) -> Result<()> {
        let luid = self.get_luid();
        unsafe {
            for allowed_ip in config.peers.iter().flat_map(|p| p.allowed_ips.iter()) {
                let mut default_route = std::mem::zeroed::<MIB_IPFORWARD_ROW2>();
                InitializeIpForwardEntry(&mut default_route);
                default_route.InterfaceLuid = std::mem::transmute::<u64, Ndis::NET_LUID_LH>(luid);
                default_route.Metric = 5;

                match allowed_ip {
                    IpNet::V4(v4) => {
                        default_route.DestinationPrefix.Prefix.si_family = AF_INET;
                        default_route.DestinationPrefix.Prefix.Ipv4.sin_addr =
                            std::mem::transmute::<[u8; 4], IN_ADDR>(v4.addr().octets());

                        default_route.DestinationPrefix.PrefixLength = v4.prefix_len();

                        //Next hop is 0.0.0.0/0, because it is the address of a local interface
                        //(the wireguard interface). So because the struct is zeroed we don't need
                        //to set anything except the address family
                        default_route.NextHop.si_family = AF_INET;
                    }
                    IpNet::V6(v6) => {
                        default_route.DestinationPrefix.Prefix.si_family = AF_INET6;
                        default_route.DestinationPrefix.Prefix.Ipv6.sin6_addr =
                            std::mem::transmute::<[u8; 16], IN6_ADDR>(v6.addr().octets());

                        default_route.DestinationPrefix.PrefixLength = v6.prefix_len();
                        default_route.NextHop.si_family = AF_INET6;
                    }
                }

                let err = CreateIpForwardEntry2(&default_route);
                if err != ERROR_SUCCESS && err != ERROR_OBJECT_ALREADY_EXISTS {
                    return win_error("CreateIpForwardEntry2", err);
                }
            }

            let mut ip_interface = std::mem::zeroed::<MIB_IPINTERFACE_ROW>();
            InitializeIpInterfaceEntry(&mut ip_interface);
            ip_interface.InterfaceLuid = std::mem::transmute::<u64, Ndis::NET_LUID_LH>(luid);

            for interface_addr in interface_addrs {
                let mut address_row = std::mem::zeroed::<MIB_UNICASTIPADDRESS_ROW>();
                InitializeUnicastIpAddressEntry(&mut address_row);
                address_row.InterfaceLuid = std::mem::transmute::<u64, Ndis::NET_LUID_LH>(luid);
                address_row.OnLinkPrefixLength = interface_addr.prefix_len();
                address_row.DadState = IpDadStatePreferred;

                match interface_addr {
                    IpNet::V4(interface_addr_v4) => {
                        ip_interface.Family = AF_INET;

                        address_row.Address.Ipv4.sin_family = AF_INET;
                        address_row.Address.Ipv4.sin_addr = std::mem::transmute::<[u8; 4], IN_ADDR>(
                            interface_addr_v4.addr().octets(),
                        );
                    }
                    IpNet::V6(interface_addr_v6) => {
                        ip_interface.Family = AF_INET6;

                        address_row.Address.Ipv6.sin6_family = AF_INET6;
                        address_row.Address.Ipv6.sin6_addr =
                            std::mem::transmute::<[u8; 16], IN6_ADDR>(
                                interface_addr_v6.addr().octets(),
                            );
                    }
                }

                let err = CreateUnicastIpAddressEntry(&address_row);
                if err != ERROR_SUCCESS && err != ERROR_OBJECT_ALREADY_EXISTS {
                    return win_error("CreateUnicastIpAddressEntry", err);
                }
            }

            let err = GetIpInterfaceEntry(&mut ip_interface);
            if err != ERROR_SUCCESS {
                return win_error("GetIpInterfaceEntry", err);
            }
            ip_interface.UseAutomaticMetric = false;
            ip_interface.Metric = metric;
            ip_interface.NlMtu = 1420;
            ip_interface.SitePrefixLength = 0;
            let err = SetIpInterfaceEntry(&mut ip_interface);
            if err != ERROR_SUCCESS {
                return win_error("SetIpInterfaceEntry", err);
            }

            Ok(())
        }
    }

    /// Get the state of this adapter
    pub fn is_up(&self) -> Result<bool> {
        Ok(self.get_adapter_state()? == WIREGUARD_STATE_UP)
    }

    /// Puts this adapter into the up state
    pub fn up(&self) -> Result<()> {
        rg_result(unsafe { (self.wireguard.RgTunnelSetUp)(self.adapter.0, 1) })
    }

    /// Puts this adapter into the down state
    pub fn down(&self) -> Result<()> {
        rg_result(unsafe { (self.wireguard.RgTunnelSetUp)(self.adapter.0, 0) })
    }

    /// Retrieves the adapter link state (up/down), as [`WIREGUARD_STATE_UP`] or
    /// [`WIREGUARD_STATE_DOWN`]
    pub fn get_adapter_state(&self) -> Result<i32> {
        match self.info()?.State {
            RG_TUNNEL_STATE_UP => Ok(WIREGUARD_STATE_UP),
            RG_TUNNEL_STATE_DOWN => Ok(WIREGUARD_STATE_DOWN),
            // The driver could not be asked, which wireguard-nt reports as a failure
            _ => Err(Error::Driver(std::io::Error::from_raw_os_error(
                ERROR_INVALID_STATE as i32,
            ))),
        }
    }

    /// Returns the adapter's LUID.
    /// This is a 64bit unique identifier that windows uses when referencing this adapter
    pub fn get_luid(&self) -> u64 {
        self.info().map(|info| info.Luid).unwrap_or(0)
    }

    /// Sets the logging level of this adapter
    ///
    /// Log messages will be sent to the current logger (set using [`crate::set_logger`])
    pub fn set_logging(&self, level: AdapterLoggingLevel) -> bool {
        let mode = match level {
            AdapterLoggingLevel::Off => RG_DRIVER_LOG_OFF,
            AdapterLoggingLevel::On => RG_DRIVER_LOG_ON,
            AdapterLoggingLevel::OnWithPrefix => RG_DRIVER_LOG_ON_WITH_INDEX,
        };
        unsafe { (self.wireguard.RgTunnelSetDriverLog)(self.adapter.0, mode) == ERROR_SUCCESS }
    }

    /// Whether rustguard.dll has the firewall (it was built with its firewall feature). Without
    /// it the firewall and TP-Lite methods fail with `ERROR_CALL_NOT_IMPLEMENTED`.
    pub fn has_firewall(&self) -> bool {
        self.wireguard.firewall.is_some()
    }

    fn firewall(&self) -> Result<&RgFirewall> {
        self.wireguard.firewall.as_ref().ok_or_else(|| {
            Error::Driver(std::io::Error::from_raw_os_error(
                ERROR_CALL_NOT_IMPLEMENTED as i32,
            ))
        })
    }

    /// Switches the adapter's firewall (libfirewall, run inside the driver) on or off.
    /// Switching on allocates its tables in full, `sizes` or libfirewall's defaults, and applies
    /// the chain and TP-Lite collection set while it was off; switching off frees them, keeping
    /// the chain and TP-Lite collection.
    pub fn firewall_set_enabled(&self, enabled: bool, sizes: Option<FirewallSizes>) -> Result<()> {
        let fw = self.firewall()?;
        let sizes_ptr = sizes
            .as_ref()
            .map_or(ptr::null(), |s| s as *const FirewallSizes);
        rg_result(unsafe { (fw.RgFirewallSetEnabled)(self.adapter.0, enabled as i32, sizes_ptr) })
    }

    /// Whether the adapter's firewall is on, and the table sizes last set
    pub fn firewall_enabled(&self) -> Result<(bool, FirewallSizes)> {
        let fw = self.firewall()?;
        let mut enabled = 0;
        let mut sizes = FirewallSizes::default();
        rg_result(unsafe { (fw.RgFirewallGetEnabled)(self.adapter.0, &mut enabled, &mut sizes) })?;
        Ok((enabled != 0, sizes))
    }

    /// Sets the firewall's chain (libfirewall's `libfw_configure_chain_v2`), or removes it with a
    /// null `chain` (everything is accepted). Kept while the firewall is off. A chain the driver
    /// refuses (`ERROR_INVALID_PARAMETER`) changes nothing.
    ///
    /// # Safety
    /// `chain` is null or points to a valid libfirewall `LibfwChainV2`: its rules, their filters
    /// and their action data, all valid for the duration of the call (they are copied).
    pub unsafe fn firewall_set_chain(&self, chain: *const c_void) -> Result<()> {
        let fw = self.firewall()?;
        rg_result(unsafe { (fw.RgFirewallSetChain)(self.adapter.0, chain) })
    }

    /// Resets the tracked connections of the peer with `public_key` (libfirewall's
    /// `libfw_trigger_stale_connection_close`): TCP resets, and ICMP port unreachables for UDP, to
    /// this device's stack. Does nothing with the firewall off.
    pub fn firewall_reset_peer(&self, public_key: &[u8; 32]) -> Result<()> {
        let fw = self.firewall()?;
        rg_result(unsafe { (fw.RgFirewallResetPeer)(self.adapter.0, public_key.as_ptr()) })
    }

    /// Starts TP-Lite stats collection (libfirewall's `libfw_enable_tp_lite_stats_collection`),
    /// `config` being its JSON. `callback` gets the stats, with `context`, from a thread of the
    /// driver's tunnel (the domain strings are valid only during the call). Replaces a
    /// collection started before.
    ///
    /// # Safety
    /// `callback` may be called with `context` from any thread, until [`Self::tp_lite_stop`]
    /// returns or the adapter is dropped.
    pub unsafe fn tp_lite_start(
        &self,
        config: &CStr,
        callback: LibfwCollectTpLiteStatsCallback,
        context: *mut c_void,
    ) -> Result<()> {
        let fw = self.firewall()?;
        rg_result(unsafe { (fw.RgTpLiteStart)(self.adapter.0, config.as_ptr(), callback, context) })
    }

    /// Stops TP-Lite stats collection; when it returns the callback is no longer called
    pub fn tp_lite_stop(&self) -> Result<()> {
        let fw = self.firewall()?;
        rg_result(unsafe { (fw.RgTpLiteStop)(self.adapter.0) })
    }

    // Conversion from Windows NT time format (UTC, 100ns since 1/1/1601)
    fn windows_system_time_to_duration(windows_system_time: u64) -> Duration {
        if 0 == windows_system_time {
            Duration::new(0, 0)
        } else {
            // x*100 ns => y*s
            let winsystime_secs: u64 = windows_system_time / (10 * 1000 * 1000);
            // Time conversion offset: seconds between Windows' epoch 1-1-1601 and UNIX epoch 1-1-1970
            const UNIX_EPOCH_FROM_1_1_1601: u64 = 11644473600;
            Duration::from_secs(winsystime_secs - UNIX_EPOCH_FROM_1_1_1601)
        }
    }

    /// Gets the current configuration of this adapter as wireguard_uapi::get::Peer struct
    ///
    /// This is reimplementation of wg-nt-wrapper get_config() function with
    /// return type that is compatible with telio::Adapter type.
    ///
    /// It also fixes wrapper issues with timestamp underflow, and sets all
    /// required fields, e.g. flags, appropriately
    pub fn get_config_uapi(&self) -> Result<get::Device> {
        Ok(self.get_config_uapi_with_ciphers()?.0)
    }

    /// [`Self::get_config_uapi`], with the suite of each peer's current session (in the same order
    /// as the peers), which get::Peer has no field for. Only for peers with a cipher suite
    /// configured (their supported_ciphers set): others always run ChaCha20-Poly1305
    pub fn get_config_uapi_with_ciphers(&self) -> Result<(get::Device, Vec<Option<Cipher>>)> {
        let status = self.query()?;
        let interface = status.status();

        let mut wg_interface = get::Device {
            ifindex: 0,
            ifname: String::new(),
            //unused on Windows
            fwmark: 0,
            listen_port: interface.ListenPort,
            private_key: Some(interface.PrivateKey.into()),
            public_key: Some(interface.PublicKey.into()),
            peers: Vec::with_capacity(interface.PeerCount as usize),
        };
        let mut ciphers = Vec::with_capacity(interface.PeerCount as usize);

        for peer in status.peers() {
            let configured =
                peer.Fields & RG_PEER_CIPHER_SUITE != 0 && peer.CipherSuite != RG_CIPHER_SUITE_NONE;
            ciphers.push(
                (configured && peer.Fields & RG_PEER_CURRENT_CIPHER_SUITE != 0)
                    .then(|| cipher_from_suite(peer.CurrentCipherSuite))
                    .flatten(),
            );

            let endpoint = if peer.Fields & RG_PEER_ENDPOINT != 0 {
                from_sockaddr_inet(&peer.Endpoint)
            } else {
                None
            };

            let wg_peer = wireguard_uapi::get::Peer {
                persistent_keepalive_interval: (peer.Fields & RG_PEER_KEEPALIVE != 0)
                    .then_some(peer.KeepaliveSeconds)
                    .unwrap_or_default(),
                public_key: peer.PublicKey.into(),
                preshared_key: (peer.Fields & RG_PEER_PRESHARED_KEY != 0)
                    .then_some(peer.PresharedKey.into())
                    .unwrap_or_default(),
                endpoint,
                tx_bytes: peer.TxBytes,
                rx_bytes: peer.RxBytes,
                last_handshake_time: Self::windows_system_time_to_duration(peer.LastHandshake),
                protocol_version: 1,
                allowed_ips: prefixes(peer)
                    .iter()
                    .map(|prefix| {
                        let ip = from_prefix(prefix);
                        wireguard_uapi::get::AllowedIp {
                            family: match ip {
                                IpNet::V4(_) => 4,
                                IpNet::V6(_) => 6,
                            },
                            ipaddr: ip.addr(),
                            cidr_mask: ip.prefix_len(),
                        }
                    })
                    .collect(),
            };
            wg_interface.peers.push(wg_peer);
        }

        Ok((wg_interface, ciphers))
    }

    /// Gets the current configuration of this adapter
    pub fn get_config(&self) -> Result<WireguardInterface> {
        let status = self.query()?;
        let interface = status.status();

        let mut flags = InterfaceFlags::HAS_PUBLIC_KEY | InterfaceFlags::HAS_LISTEN_PORT;
        if interface.Fields & RG_CONFIG_PRIVATE_KEY != 0 {
            flags |= InterfaceFlags::HAS_PRIVATE_KEY;
        }

        let mut wg_interface = WireguardInterface {
            flags: flags.bits(),
            listen_port: interface.ListenPort,
            private_key: interface.PrivateKey,
            public_key: interface.PublicKey,
            peers: Vec::with_capacity(interface.PeerCount as usize),
        };

        for peer in status.peers() {
            let mut flags = PeerFlags::HAS_PUBLIC_KEY;
            if peer.Fields & RG_PEER_PRESHARED_KEY != 0 {
                flags |= PeerFlags::HAS_PRESHARED_KEY;
            }
            if peer.Fields & RG_PEER_KEEPALIVE != 0 {
                flags |= PeerFlags::HAS_PERSISTENT_KEEPALIVE;
            }
            let endpoint = if peer.Fields & RG_PEER_ENDPOINT != 0 {
                flags |= PeerFlags::HAS_ENDPOINT;
                from_sockaddr_inet(&peer.Endpoint)
            } else {
                None
            };

            let last_handshake = if peer.LastHandshake == 0 {
                None
            } else {
                // The number of 100ns intervals between 1-1-1600 and 1-1-1970
                const UNIX_EPOCH_FROM_1_1_1600: u64 = 116444736000000000;
                let ns_from_unix_epoch =
                    peer.LastHandshake.saturating_sub(UNIX_EPOCH_FROM_1_1_1600) * 100;
                Some(SystemTime::UNIX_EPOCH + Duration::from_nanos(ns_from_unix_epoch))
            };

            wg_interface.peers.push(WireguardPeer {
                flags: flags.bits(),
                public_key: peer.PublicKey,
                preshared_key: peer.PresharedKey,
                persistent_keepalive: peer.KeepaliveSeconds,
                endpoint: endpoint
                    .unwrap_or_else(|| SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))),
                tx_bytes: peer.TxBytes,
                rx_bytes: peer.RxBytes,
                last_handshake,
                allowed_ips: prefixes(peer).iter().map(from_prefix).collect(),
            });
        }
        Ok(wg_interface)
    }
}

#[derive(Debug)]
pub struct WireguardPeer {
    /// Bitwise combination of flags
    pub flags: WIREGUARD_PEER_FLAG,
    /// Public key, the peer's primary identifier
    pub public_key: [u8; 32usize],
    /// Preshared key for additional layer of post-quantum resistance
    pub preshared_key: [u8; 32usize],
    /// Seconds interval, or 0 to disable
    pub persistent_keepalive: u16,
    /// Endpoint, with IP address and UDP port number
    pub endpoint: SocketAddr,
    /// Number of bytes transmitted
    pub tx_bytes: u64,
    /// Number of bytes received
    pub rx_bytes: u64,
    /// Time of the last handshake, `None` if no handshake has occurred
    pub last_handshake: Option<SystemTime>,
    /// Number of allowed IP structs following this struct
    pub allowed_ips: Vec<IpNet>,
}

#[derive(Debug)]
pub struct WireguardInterface {
    /// Bitwise combination of flags
    pub flags: WIREGUARD_INTERFACE_FLAG,
    /// Port for UDP listen socket, or 0 to choose randomly
    pub listen_port: u16,
    /// Private key of interface
    pub private_key: [u8; 32usize],
    /// Corresponding public key of private key
    pub public_key: [u8; 32usize],
    /// Number of peer structs following this struct
    pub peers: Vec<WireguardPeer>,
}

impl Drop for Adapter {
    fn drop(&mut self) {
        //Release the tunnel on drop, which removes it if this handle created it
        //This is why we need an Arc of rustguard, so we have access to it here
        unsafe { (self.wireguard.RgTunnelRelease)(self.adapter.0) };
        self.adapter = UnsafeHandle(ptr::null_mut());
    }
}
