//! Wintun 0.14.1. Own one adapter, its point-to-point IPv4 route and a ring session.
//! No global routing, firewall or NAT settings are changed.
use super::Link;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_MORE_ITEMS, FreeLibrary, HANDLE, HMODULE},
    NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
    Networking::WinSock::*,
    System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
        LoadLibraryExW,
    },
};

const HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
pub(super) fn validate(name: &str, source: Ipv4Addr, host: Option<Ipv4Addr>) -> io::Result<()> {
    let host = host.unwrap_or(HOST);
    if name.is_empty()
        || name.encode_utf16().count() >= 128
        || name.contains(['\0', '/', '\\', '%'])
        || host == source
        || [host, source]
            .iter()
            .any(|ip| ip.is_loopback() || ip.octets()[0] == 0 || ip.octets()[0] >= 224)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Wintun needs an adapter name and distinct unicast IPv4 endpoints",
        ));
    }
    Ok(())
}

struct Module(HMODULE);
impl Drop for Module {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.0);
        }
    }
}

// Keep function pointers valid until after EndSession and CloseAdapter.
struct Api {
    create:
        unsafe extern "system" fn(*const u16, *const u16, *const windows_sys::core::GUID) -> HANDLE,
    close: unsafe extern "system" fn(HANDLE),
    luid: unsafe extern "system" fn(HANDLE, *mut NET_LUID_LH),
    start: unsafe extern "system" fn(HANDLE, u32) -> HANDLE,
    end: unsafe extern "system" fn(HANDLE),
    read_event: unsafe extern "system" fn(HANDLE) -> HANDLE,
    receive: unsafe extern "system" fn(HANDLE, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(HANDLE, *const u8),
    allocate: unsafe extern "system" fn(HANDLE, u32) -> *mut u8,
    send: unsafe extern "system" fn(HANDLE, *const u8),
    _module: Module,
}

impl Api {
    fn load() -> io::Result<Self> {
        // Never search the working directory or PATH for a privileged driver DLL.
        let h = unsafe {
            LoadLibraryExW(
                windows_sys::w!("wintun.dll"),
                null_mut(),
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if h.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "load wintun.dll from the executable directory or System32: {}",
                    io::Error::last_os_error()
                ),
            ));
        }
        let module = Module(h);
        macro_rules! symbol {
            ($name:literal) => {{
                let address = unsafe { GetProcAddress(h, concat!($name, "\0").as_ptr()) }
                    .ok_or_else(io::Error::last_os_error)?;
                // SAFETY: the types above mirror the official wintun.h exports.
                #[allow(clippy::missing_transmute_annotations)]
                unsafe {
                    std::mem::transmute(address)
                }
            }};
        }
        Ok(Self {
            create: symbol!("WintunCreateAdapter"),
            close: symbol!("WintunCloseAdapter"),
            luid: symbol!("WintunGetAdapterLUID"),
            start: symbol!("WintunStartSession"),
            end: symbol!("WintunEndSession"),
            read_event: symbol!("WintunGetReadWaitEvent"),
            receive: symbol!("WintunReceivePacket"),
            release: symbol!("WintunReleaseReceivePacket"),
            allocate: symbol!("WintunAllocateSendPacket"),
            send: symbol!("WintunSendPacket"),
            _module: module,
        })
    }
}

pub struct Session {
    api: Api,
    adapter: HANDLE,
    ring: HANDLE,
}
// SAFETY: Wintun sessions can move across threads. Only the worker accesses the ring.
unsafe impl Send for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        // Closing the adapter we created also removes its addresses and routes.
        unsafe {
            if !self.ring.is_null() {
                (self.api.end)(self.ring);
            }
            (self.api.close)(self.adapter);
        }
    }
}

impl Session {
    pub(crate) fn read_event(&self) -> HANDLE {
        // Borrowed for the session lifetime.
        unsafe { (self.api.read_event)(self.ring) }
    }
}

impl Read for Session {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut len = 0;
        // The packet is borrowed until the matching release, even on invalid length.
        unsafe {
            let packet = (self.api.receive)(self.ring, &mut len);
            if packet.is_null() {
                let err = io::Error::last_os_error();
                return Err(if err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
                    io::ErrorKind::WouldBlock.into()
                } else {
                    err
                });
            }
            let data = std::slice::from_raw_parts(packet, len as usize);
            let result = match out.get_mut(..data.len()) {
                Some(dst) => {
                    dst.copy_from_slice(data);
                    Ok(data.len())
                }
                None => Err(io::ErrorKind::InvalidData.into()),
            };
            (self.api.release)(self.ring, packet);
            result
        }
    }
}
impl Write for Session {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = u16::try_from(buf.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        // Complete every successful allocation exactly once, in order.
        unsafe {
            let packet = (self.api.allocate)(self.ring, len.into());
            if packet.is_null() {
                let err = io::Error::last_os_error();
                return Err(
                    if err.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) {
                        io::ErrorKind::WouldBlock.into()
                    } else {
                        err
                    },
                );
            }
            std::ptr::copy_nonoverlapping(buf.as_ptr(), packet, buf.len());
            (self.api.send)(self.ring, packet);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn sockaddr(ip: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(ip.octets()),
                },
            },
            ..Default::default()
        },
    }
}
fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

fn check_available(name: &[u16], host: Ipv4Addr, source: Ipv4Addr) -> io::Result<()> {
    // Avoid Wintun renaming a conflicting adapter, and leave unrelated /32
    // routes intact. A peer must belong to just one stack.
    let mut luid = NET_LUID_LH::default();
    if unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) } == 0 {
        return Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            "adapter name in use",
        ));
    }
    let mut table = null_mut();
    // IP Helper owns a variable-length table, valid until FreeMibTable.
    unsafe {
        check(GetUnicastIpAddressTable(AF_INET, &mut table))?;
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*table).Table).cast::<MIB_UNICASTIPADDRESS_ROW>(),
            (*table).NumEntries as usize,
        );
        let used = rows.iter().any(|row| {
            [host, source].contains(&Ipv4Addr::from(
                row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
            ))
        });
        FreeMibTable(table.cast());
        if used {
            return Err(io::ErrorKind::AddrInUse.into());
        }

        let mut routes = null_mut();
        check(GetIpForwardTable2(AF_INET, &mut routes))?;
        let rows = std::slice::from_raw_parts(
            std::ptr::addr_of!((*routes).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*routes).NumEntries as usize,
        );
        let conflict = rows.iter().any(|row| {
            let prefix = &row.DestinationPrefix;
            prefix.PrefixLength == 32
                && [host, source].contains(&Ipv4Addr::from(
                    prefix.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                ))
        });
        FreeMibTable(routes.cast());
        if conflict {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "endpoint already has a host route",
            ));
        }
    }
    Ok(())
}

pub fn open(
    name: &str,
    source: Ipv4Addr,
    host: Option<Ipv4Addr>,
    mtu: u16,
) -> io::Result<(Link, String)> {
    validate(name, source, host)?;
    let host = host.unwrap_or(HOST);
    let wide: Vec<_> = name.encode_utf16().chain([0]).collect();
    // Windows can still report a just-closed Wintun interface during a
    // service restart. Wait up to 2.5 s for IP Helper to retire its name,
    // addresses and routes. Never take over an existing interface.
    for attempt in 0..=50 {
        match check_available(&wide, host, source) {
            Ok(()) => break,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempt < 50 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
    let api = Api::load()?;
    let adapter = unsafe { (api.create)(wide.as_ptr(), windows_sys::w!("imp-tcp"), null()) };
    if adapter.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut session = Session {
        api,
        adapter,
        ring: null_mut(),
    };
    // All configuration addresses the freshly created adapter by LUID. The
    // stack owns the peer address, so Windows only gets a /32 route to it.
    unsafe {
        session.ring = (session.api.start)(adapter, 0x400000);
        if session.ring.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut luid = NET_LUID_LH::default();
        (session.api.luid)(adapter, &mut luid);
        let mut iface = MIB_IPINTERFACE_ROW::default();
        InitializeIpInterfaceEntry(&mut iface);
        iface.Family = AF_INET;
        iface.InterfaceLuid = luid;
        check(GetIpInterfaceEntry(&mut iface))?;
        iface.SitePrefixLength = 0;
        iface.NlMtu = mtu.into();
        check(SetIpInterfaceEntry(&mut iface))?;
        let mut addr = MIB_UNICASTIPADDRESS_ROW::default();
        InitializeUnicastIpAddressEntry(&mut addr);
        addr.InterfaceLuid = luid;
        addr.Address = sockaddr(host);
        addr.OnLinkPrefixLength = 32;
        addr.DadState = IpDadStatePreferred;
        check(CreateUnicastIpAddressEntry(&addr))?;
        let mut route = MIB_IPFORWARD_ROW2::default();
        InitializeIpForwardEntry(&mut route);
        route.InterfaceLuid = luid;
        route.DestinationPrefix.Prefix = sockaddr(source);
        route.DestinationPrefix.PrefixLength = 32;
        route.NextHop = sockaddr(Ipv4Addr::UNSPECIFIED);
        route.Protocol = RouteProtocolNetMgmt;
        route.Metric = 0;
        check(CreateIpForwardEntry2(&route))?;
    }
    Ok((Link::new(session, mtu.into(), &[]), name.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use smoltcp::wire::{IpProtocol, Ipv4Packet, TcpPacket};
    use std::net::{SocketAddrV4, TcpStream};
    use std::time::{Duration, Instant};

    #[test]
    fn validate_endpoints() {
        let peer = Ipv4Addr::new(192, 0, 2, 2);
        assert!(validate("imp0", peer, None).is_ok());
        for name in ["", "a\0b", "a/b", &"a".repeat(128)] {
            assert!(validate(name, peer, None).is_err());
        }
        for host in [
            peer,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
        ] {
            assert!(validate("imp0", peer, Some(host)).is_err());
        }
    }

    #[test]
    #[ignore = "uses an elevated, temporary Wintun adapter"]
    fn native_syn() {
        let expected = std::env::var("IMP_EXPECT_SERVER").ok();
        for (mtu, last) in [(1500, 6), (1280, 10)] {
            let host = Ipv4Addr::new(192, 0, 2, last - 1);
            let peer = Ipv4Addr::new(192, 0, 2, last);
            let (mut link, _) = open(&format!("imp-capture-{mtu}"), peer, Some(host), mtu).unwrap();
            for (port, wait) in [(443, 3800), (80, 550), (443, 550)] {
                let start = Instant::now();
                let remote = SocketAddrV4::new(peer, port);
                let result =
                    TcpStream::connect_timeout(&remote.into(), Duration::from_millis(wait));
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
                let mut count = 0;
                let mut buf = [0; 65535];
                loop {
                    let n = match link.file.read(&mut buf) {
                        Ok(n) => n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("{e}"),
                    };
                    if buf[0] >> 4 != 4 {
                        continue;
                    }
                    let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
                    if ip.next_header() != IpProtocol::Tcp
                        || ip.src_addr() != host
                        || ip.dst_addr() != peer
                    {
                        continue;
                    }
                    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    if tcp.dst_port() != port || !tcp.syn() || tcp.ack() {
                        continue;
                    }
                    println!(
                        "NATIVE mtu={mtu} dst={port} n={count} ttl={} dscp={} ecn={} df={} id={} iplen={} flags={:02x} window={} opts={:02x?}",
                        ip.hop_limit(),
                        ip.dscp(),
                        ip.ecn(),
                        ip.dont_frag(),
                        ip.ident(),
                        ip.total_len(),
                        ip.payload()[13],
                        tcp.window_len(),
                        tcp.options()
                    );
                    if let Some(server) = expected.as_deref() {
                        crate::windows_syn::check(&buf[..n], mtu, count, server);
                    }
                    count += 1;
                }
                if expected.is_some() && wait == 3800 {
                    assert!(count >= 3, "missing SYN retries");
                }
                assert!(count > 0, "missing SYN after {:?}", start.elapsed());
            }
        }
    }
}
