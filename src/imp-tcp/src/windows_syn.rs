//! Compare the native Wintun capture and the portable stack against the same
//! stable fields. Ports, sequence numbers, checksums and initial IDs vary.
use crate::Options;
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Loopback, Medium, RxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Packet, TcpPacket};
use std::net::Ipv4Addr;

pub(crate) fn check(packet: &[u8], mtu: u16, attempt: usize, server: &str) {
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    let window = match (server, mtu) {
        ("windows-2022", 1500) => 64240,
        ("windows-2022", 1280) => 64480,
        ("windows-2025", 1500 | 1280) => 65535,
        _ => panic!("unknown fixture {server} mtu {mtu}"),
    };
    assert_eq!((ip.header_len(), ip.total_len()), (20, 52));
    assert_eq!((ip.hop_limit(), ip.dscp()), (128, 0));
    assert!(ip.dont_frag());
    assert_eq!(ip.ecn(), if attempt < 2 { 2 } else { 0 });
    assert_eq!(ip.payload()[13], if attempt < 2 { 0xc2 } else { 2 });
    assert_eq!(tcp.window_len(), window);
    let [hi, lo] = (mtu - 40).to_be_bytes();
    assert_eq!(tcp.options(), &[2, 4, hi, lo, 1, 3, 3, 8, 1, 1, 4, 2]);
}

// Loopback normally has an MTU of 65535 and ignores checksums.
struct Capture(Loopback, u16);
impl Device for Capture {
    type RxToken<'a> = <Loopback as Device>::RxToken<'a>;
    type TxToken<'a> = <Loopback as Device>::TxToken<'a>;
    fn receive(&mut self, now: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.0.receive(now)
    }
    fn transmit(&mut self, now: Instant) -> Option<Self::TxToken<'_>> {
        self.0.transmit(now)
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = self.0.capabilities();
        caps.max_transmission_unit = self.1.into();
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

#[test]
fn server_syn_and_retries() {
    for (server, options) in [
        ("windows-2022", Options::windows_2022()),
        ("windows-2025", Options::windows_2025()),
    ] {
        options.validate().unwrap();
        for mtu in [1500, 1280] {
            let mut dev = Capture(Loopback::new(Medium::Ip), mtu);
            let config = Config::new(HardwareAddress::Ip);
            let mut iface = Interface::new(config, &mut dev, Instant::ZERO);
            let src = Ipv4Addr::new(192, 0, 2, 1);
            let dst = Ipv4Addr::new(192, 0, 2, 2);
            iface.update_ip_addrs(|ips| ips.push(IpCidr::new(src.into(), 32)).unwrap());
            let mut socket = options.socket();
            socket
                .connect(iface.context(), (dst, 443), (src, 50000))
                .unwrap();
            let mut sockets = SocketSet::new(vec![]);
            sockets.add(socket);
            let mut previous = None;
            for (attempt, ms) in [0, 1000, 3000].into_iter().enumerate() {
                let now = Instant::from_millis(ms);
                iface.poll(now, &mut dev, &mut sockets);
                let (frame, _) = dev.receive(now).expect("missing SYN");
                frame.consume(|packet| {
                    check(packet, mtu, attempt, server);
                    let ip = Ipv4Packet::new_checked(packet).unwrap();
                    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                    assert!(ip.verify_checksum());
                    assert!(tcp.verify_checksum(&src.into(), &dst.into()));
                    if let Some((id, seq)) = previous {
                        assert_eq!((ip.ident(), tcp.seq_number()), (id, seq));
                    }
                    previous = Some((ip.ident().wrapping_add(1), tcp.seq_number()));
                });
            }
        }
    }
}
