//! Outbound IPv4 TCP over Linux TUN, macOS utun or Windows Wintun. One worker owns packet I/O
//! per stack. Streams access the TCP buffers directly, without a relay process.
mod device;
mod ffi;
#[cfg(all(test, target_os = "macos"))]
mod native_syn;
mod reactor;
#[cfg(feature = "tokio")]
mod runtime;
#[cfg(test)]
mod windows_syn;

use reactor::{Engine, Worker};
use smoltcp::socket::tcp::{self, State};
use smoltcp::time::Duration as TcpDuration;
use smoltcp::wire::{TcpTimestampGenerator, TcpTxPolicy};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU16;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Instant;

#[derive(Clone, Copy, Debug, Default)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(rename_all = "lowercase")
)]
pub enum Congestion {
    #[default]
    Cubic,
    Reno,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(rename_all = "lowercase")
)]
pub enum IpId {
    #[default]
    Zero,
    Sequential,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(rename_all = "lowercase")
)]
pub enum OptionPadding {
    #[default]
    Zero,
    Nop,
    /// Prefix window scale with one NOP and timestamps with two.
    Aligned,
    /// Aligned, with two more NOPs before SACK-permitted.
    #[cfg_attr(feature = "serde", serde(rename = "aligned_sack"))]
    AlignedSack,
}

fn timestamp<const MS: u128>() -> u32 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    (ORIGIN.get_or_init(Instant::now).elapsed().as_millis() / MS) as u32
}

fn clock(tick_ms: u16) -> Option<TcpTimestampGenerator> {
    Some(match tick_ms {
        1 => timestamp::<1>,
        4 => timestamp::<4>,
        10 => timestamp::<10>,
        100 => timestamp::<100>,
        1000 => timestamp::<1000>,
        _ => return None,
    })
}

/// Transport settings are copied into each new connection. Buffer sizes
/// influence the receive window. Negotiated values remain owned by smoltcp.
#[derive(Clone, Copy, Debug)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Deserialize),
    serde(default, deny_unknown_fields)
)]
pub struct Options {
    pub recv_buffer: usize,
    pub send_buffer: usize,
    pub connect_timeout_ms: u32,
    pub keepalive_ms: u32,
    pub idle_timeout_ms: u32,
    pub ack_delay_ms: u16,
    pub hop_limit: u8,
    pub dscp: u8,
    pub dont_fragment: bool,
    pub ip_id: IpId,
    pub timestamp_tick_ms: u16,
    pub window_scale: Option<u8>,
    /// TCP option kind numbers. Disabled options are skipped.
    pub option_order: [u8; 4],
    pub option_padding: OptionPadding,
    pub initial_cwnd_segments: Option<u8>,
    pub initial_rto_ms: u32,
    pub max_retransmissions: Option<u8>,
    pub nodelay: bool,
    pub timestamps: bool,
    pub randomize_timestamp: bool,
    pub ecn: bool,
    /// Retransmissions that keep the ECN offer before falling back.
    pub ecn_syn_retries: u8,
    /// Mark ECN-capable SYNs with IPv4 ECT(0).
    pub syn_ect: bool,
    /// Round the initial window down to a whole number of advertised segments.
    pub whole_mss_window: bool,
    /// Maximum advertised MSS in bytes. The interface MTU still applies.
    pub mss_cap: Option<NonZeroU16>,
    /// Cap the unscaled SYN receive window only, in bytes.
    pub initial_window_cap: Option<NonZeroU16>,
    pub sack: bool,
    pub window_scaling: bool,
    pub congestion: Congestion,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            recv_buffer: 65536,
            send_buffer: 65536,
            connect_timeout_ms: 10000,
            keepalive_ms: 0,
            idle_timeout_ms: 300_000,
            ack_delay_ms: 10,
            hop_limit: 64,
            dscp: 0,
            dont_fragment: true,
            ip_id: IpId::Zero,
            timestamp_tick_ms: 1,
            window_scale: None,
            option_order: [2, 3, 4, 8],
            option_padding: OptionPadding::Zero,
            initial_cwnd_segments: None,
            initial_rto_ms: 1000,
            max_retransmissions: None,
            nodelay: true,
            timestamps: true,
            randomize_timestamp: false,
            ecn: false,
            ecn_syn_retries: 0,
            syn_ect: false,
            whole_mss_window: false,
            mss_cap: None,
            initial_window_cap: None,
            sack: true,
            window_scaling: true,
            congestion: Congestion::Cubic,
        }
    }
}

impl Options {
    /// IPv4 handshake observed on macOS 27 over utun. MSS follows the link MTU.
    pub fn macos() -> Self {
        Self {
            window_scale: Some(6),
            option_order: [2, 3, 8, 4],
            option_padding: OptionPadding::Aligned,
            randomize_timestamp: true,
            ecn: true,
            ..Self::default()
        }
    }

    /// Windows Server 2025 build 26100 on Wintun, with system ECN enabled.
    pub fn windows_2025() -> Self {
        Self {
            hop_limit: 128,
            ip_id: IpId::Sequential,
            window_scale: Some(8),
            option_padding: OptionPadding::AlignedSack,
            timestamps: false,
            ecn: true,
            ecn_syn_retries: 1,
            syn_ect: true,
            ..Self::default()
        }
    }

    /// Windows Server 2022 build 20348 on Wintun, with system ECN enabled.
    pub fn windows_2022() -> Self {
        Self {
            whole_mss_window: true,
            ..Self::windows_2025()
        }
    }

    fn tx_policy(&self) -> Option<TcpTxPolicy> {
        TcpTxPolicy::new(
            self.dscp,
            self.dont_fragment,
            self.ip_id == IpId::Sequential,
            self.option_order,
            self.option_padding == OptionPadding::Nop,
        )
        .map(|policy| match self.option_padding {
            OptionPadding::Aligned => policy.with_alignment(),
            OptionPadding::AlignedSack => policy.with_sack_alignment(),
            _ => policy,
        })
    }

    pub fn validate(&self) -> io::Result<()> {
        let invalid = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
        if !self.ecn && (self.syn_ect || self.ecn_syn_retries != 0) {
            return Err(invalid("syn_ect and ecn_syn_retries require ecn"));
        }
        if self.dscp > 63 {
            return Err(invalid("dscp must be 0..=63"));
        }
        if !self.dont_fragment && self.ip_id == IpId::Zero {
            return Err(invalid("dont_fragment=false requires sequential ip_id"));
        }
        if self.tx_policy().is_none() {
            return Err(invalid(
                "option_order must be a permutation of [2, 3, 4, 8]",
            ));
        }
        if self.window_scale.is_some_and(|shift| {
            !self.window_scaling || shift > 14 || self.recv_buffer < (1usize << shift)
        }) {
            return Err(invalid(
                "window_scale requires window_scaling, shift 0..=14 and at least one window unit of buffer",
            ));
        }
        if clock(self.timestamp_tick_ms).is_none() {
            return Err(invalid("timestamp_tick_ms must be 1, 4, 10, 100 or 1000"));
        }
        if self
            .initial_cwnd_segments
            .is_some_and(|n| !(1..=10).contains(&n))
        {
            return Err(invalid("initial_cwnd_segments must be 1..=10"));
        }
        if !(1000..=60000).contains(&self.initial_rto_ms) {
            return Err(invalid("initial_rto_ms must be 1000..=60000"));
        }
        if self.mss_cap.is_some_and(|cap| cap.get() < 48) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MSS cap must be at least 48 bytes",
            ));
        }
        if !(1024..=16 * 1024 * 1024).contains(&self.recv_buffer)
            || !(1024..=16 * 1024 * 1024).contains(&self.send_buffer)
            || self.hop_limit == 0
            || self.connect_timeout_ms == 0
            || self.ack_delay_ms > 500
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TCP options",
            ));
        }
        Ok(())
    }

    fn socket(self) -> tcp::Socket<'static> {
        let mut socket = tcp::Socket::new_with_handshake(
            tcp::SocketBuffer::new(vec![0; self.recv_buffer]),
            tcp::SocketBuffer::new(vec![0; self.send_buffer]),
            tcp::HandshakeOptions {
                tx_policy: self.tx_policy().expect("validated by start_connect"),
                window_scale: self.window_scale,
                initial_cwnd_segments: self.initial_cwnd_segments,
                initial_rto_ms: self.initial_rto_ms,
                max_retransmissions: self.max_retransmissions,
                mss_cap: self.mss_cap,
                initial_window_cap: self.initial_window_cap,
                sack: self.sack,
                window_scaling: self.window_scaling,
                randomize_timestamp: self.randomize_timestamp && self.timestamps,
                ecn: self.ecn,
                ecn_syn_retries: self.ecn_syn_retries,
                syn_ect: self.syn_ect,
                whole_mss_window: self.whole_mss_window,
            },
        );
        socket.set_congestion_control(match self.congestion {
            Congestion::Cubic => tcp::CongestionControl::Cubic,
            Congestion::Reno => tcp::CongestionControl::Reno,
        });
        socket.set_hop_limit(Some(self.hop_limit));
        socket.set_nagle_enabled(!self.nodelay);
        socket.set_ack_delay(
            (self.ack_delay_ms > 0).then(|| TcpDuration::from_millis(self.ack_delay_ms.into())),
        );
        socket.set_keep_alive(
            (self.keepalive_ms > 0).then(|| TcpDuration::from_millis(self.keepalive_ms.into())),
        );
        if self.timestamps {
            socket.set_tsval_generator(clock(self.timestamp_tick_ms));
        }
        socket
    }
}

#[derive(Clone)]
pub struct Stack(Arc<Worker>);

impl Stack {
    /// Attach to Linux IFF_TUN | IFF_NO_PI or create a new macOS utun or Windows Wintun.
    /// On macOS and Windows the default host endpoint is 192.0.2.1.
    pub fn open(tun: &str, source: Ipv4Addr, mtu: u16, limit: usize) -> io::Result<Self> {
        Self::open_with_host(tun, source, mtu, limit, None)
    }

    /// Check device settings without opening a socket or changing the host.
    pub fn validate_config(
        tun: &str,
        source: Ipv4Addr,
        mtu: u16,
        limit: usize,
        host: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        if !valid_unicast(source) || !(576..=9000).contains(&mtu) || !(1..=32768).contains(&limit) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        device::validate(tun, source, host)
    }

    /// Override the macOS or Windows host endpoint. On Linux configure the TUN externally
    /// and pass None. In both cases source belongs to the userspace stack.
    pub fn open_with_host(
        tun: &str,
        source: Ipv4Addr,
        mtu: u16,
        limit: usize,
        host: Option<Ipv4Addr>,
    ) -> io::Result<Self> {
        Self::validate_config(tun, source, mtu, limit, host)?;
        let (link, name) = device::open(tun, source, host, mtu)?;
        Worker::start(link, name, source, limit).map(|worker| Self(Arc::new(worker)))
    }

    /// Actual interface name, including the kernel-selected unit for macOS utun.
    pub fn interface_name(&self) -> &str {
        &self.0.name
    }

    /// Begin a nonblocking active open. Dropping the stream cancels an
    /// in-progress connection. Await Stream::connected before sending data.
    pub fn start_connect(&self, remote: SocketAddrV4, options: Options) -> io::Result<Stream> {
        options.validate()?;
        if !valid_unicast(*remote.ip()) || remote.port() == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let local = self.0.with(|engine| engine.connect(remote, options))?;
        Ok(Stream {
            stack: self.clone(),
            local,
        })
    }

    pub async fn connect(&self, remote: SocketAddrV4, options: Options) -> io::Result<Stream> {
        let mut stream = self.start_connect(remote, options)?;
        stream.connected().await?;
        Ok(stream)
    }
}

fn valid_unicast(addr: Ipv4Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast()
}

pub struct Stream {
    stack: Stack,
    local: SocketAddrV4,
}

impl Stream {
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.local
    }

    pub async fn connected(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_connected(cx)).await
    }

    pub fn poll_connected(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.access(cx, true, |socket| {
            if socket.state() == State::Closed {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            Poll::Ready(Ok(0))
        })
        .map_ok(|_| ())
    }

    pub fn poll_recv(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.access(cx, false, |s| match s.recv_slice(buf) {
            Ok(0) => Poll::Pending,
            Ok(n) => Poll::Ready(Ok(n)),
            Err(tcp::RecvError::Finished) => Poll::Ready(Ok(0)),
            Err(tcp::RecvError::InvalidState) => {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
        })
    }

    pub fn poll_send(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.access(cx, true, |s| match s.send_slice(buf) {
            Ok(0) => Poll::Pending,
            Ok(n) => Poll::Ready(Ok(n)),
            Err(_) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        })
    }

    fn access(
        &self,
        cx: &mut Context<'_>,
        write: bool,
        op: impl FnOnce(&mut tcp::Socket<'_>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let port = self.local.port();
        let result = self.stack.0.with(|e| {
            let flow = e.flows.get_mut(&port).ok_or(io::ErrorKind::NotConnected)?;
            if let Some(kind) = flow.error {
                return Err(kind.into());
            }
            let socket = e.sockets.get_mut::<tcp::Socket>(flow.handle);
            let result = if flow.connecting.is_some() {
                Poll::Pending
            } else {
                op(socket)
            };
            if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
                flow.last_io = Instant::now();
            }
            let slot = if write {
                &mut flow.writer
            } else {
                &mut flow.reader
            };
            *slot = result.is_pending().then(|| cx.waker().clone());
            Ok(result)
        });
        result.unwrap_or_else(|err| Poll::Ready(Err(err)))
    }

    /// Queue FIN after all pending data. The receive half stays open.
    pub fn shutdown_write(&mut self) -> io::Result<()> {
        self.stack.0.with(|e| {
            let flow = &e.flows[&self.local.port()];
            if flow.connecting.is_some() {
                return Err(io::ErrorKind::NotConnected.into());
            }
            let socket = e.sockets.get_mut::<tcp::Socket>(flow.handle);
            if let Some(kind) = flow.error {
                return Err(kind.into());
            }
            socket.close();
            Ok(())
        })
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let _ = self.stack.0.with(|engine: &mut Engine| {
            engine.release(self.local.port());
            Ok(())
        });
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket, TcpRepr};
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::task::{Wake, Waker};
    use std::time::Duration;

    fn pair(limit: usize) -> (Stack, UnixDatagram) {
        pair_with_mtu(limit, 1500)
    }

    fn pair_with_mtu(limit: usize, mtu: usize) -> (Stack, UnixDatagram) {
        let (user, peer) = UnixDatagram::pair().unwrap();
        user.set_nonblocking(true).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let link = device::Link::new(OwnedFd::from(user).into(), mtu, &[]);
        let stack = Stack(Arc::new(
            Worker::start(link, "test".into(), Ipv4Addr::new(192, 0, 2, 1), limit).unwrap(),
        ));
        (stack, peer)
    }
    const REMOTE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 443);

    // Shared by the live native capture and the offline stack regression test.
    pub(crate) fn check_macos_syn(packet: &[u8], mtu: u16, retry: bool) -> u32 {
        let ip = Ipv4Packet::new_checked(packet).unwrap();
        assert_eq!(ip.total_len(), 64);
        assert_eq!(ip.hop_limit(), 64);
        assert_eq!((ip.dscp(), ip.ecn(), ip.ident()), (0, 0, 0));
        assert!(ip.dont_frag());
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(ip.payload()[13], if retry { 0x02 } else { 0xc2 });
        assert_eq!(tcp.window_len(), u16::MAX);
        let [hi, lo] = (mtu - 40).to_be_bytes();
        let options = tcp.options();
        assert_eq!(&options[..12], &[2, 4, hi, lo, 1, 3, 3, 6, 1, 1, 8, 10]);
        assert_eq!(&options[16..], &[0, 0, 0, 0, 4, 2, 0, 0]);
        u32::from_be_bytes(options[12..16].try_into().unwrap())
    }

    #[test]
    fn macos_syn_and_first_retry_match_native_utun() {
        for mtu in [1500, 1280] {
            let (stack, peer) = pair_with_mtu(1, mtu.into());
            let stream = stack.start_connect(REMOTE, Options::macos()).unwrap();
            let receive = |retry| {
                let mut buf = [0; 1500];
                let len = peer.recv(&mut buf).unwrap();
                let ip = Ipv4Packet::new_checked(&buf[..len]).unwrap();
                assert!(ip.verify_checksum());
                let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
                assert_eq!(tcp.src_port(), stream.local.port());
                assert!(tcp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
                (tcp.seq_number(), check_macos_syn(&buf[..len], mtu, retry))
            };
            let start = Instant::now();
            let (seq, ts) = receive(false);
            let (retry_seq, retry_ts) = receive(true);
            assert_eq!(retry_seq, seq);
            let ticks = u128::from(retry_ts.wrapping_sub(ts));
            assert!((990..=start.elapsed().as_millis() + 1).contains(&ticks));
        }
    }

    #[test]
    fn concurrent_syns_use_their_own_options() {
        let (stack, peer) = pair(2);
        let one = stack.start_connect(REMOTE, Options::default()).unwrap();
        let two = stack
            .start_connect(
                REMOTE,
                Options {
                    recv_buffer: 16384,
                    mss_cap: NonZeroU16::new(1200),
                    initial_window_cap: NonZeroU16::new(8192),
                    sack: false,
                    window_scaling: false,
                    hop_limit: 42,
                    timestamps: false,
                    congestion: Congestion::Reno,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_ne!(one.local, two.local);
        assert!(
            matches!(stack.start_connect(REMOTE, Options::default()), Err(e) if e.kind()==io::ErrorKind::WouldBlock)
        );
        let mut ports = vec![];
        for _ in 0..2 {
            let mut buf = [0u8; 1500];
            let n = peer.recv(&mut buf).unwrap();
            let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
            assert!(ip.verify_checksum());
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            let repr = TcpRepr::parse(
                &tcp,
                &ip.src_addr().into(),
                &ip.dst_addr().into(),
                &ChecksumCapabilities::default(),
            )
            .unwrap();
            assert_eq!(repr.control, TcpControl::Syn);
            let first = repr.src_port == one.local.port();
            assert_eq!(repr.max_seg_size, Some(if first { 1460 } else { 1200 }));
            assert_eq!(repr.sack_permitted, first);
            assert_eq!(repr.window_scale, first.then_some(1));
            assert!(ip.dont_frag());
            assert_eq!(ip.ident(), 0);
            assert_eq!(ip.dscp(), 0);
            if first {
                assert_eq!(&tcp.options()[..11], &[2, 4, 5, 180, 3, 3, 1, 4, 2, 8, 10]);
                assert_eq!(tcp.options().last(), Some(&0));
            }
            assert_eq!(ip.hop_limit(), if first { 64 } else { 42 });
            assert_eq!(repr.timestamp.is_some(), first);
            assert_eq!(repr.window_len, if first { 65535 } else { 8192 });
            ports.push(repr.src_port);
        }
        assert!(ports.contains(&one.local.port()) && ports.contains(&two.local.port()));
    }

    #[test]
    fn profile_serializes_and_survives_retransmission() {
        let (stack, peer) = pair(1);
        let opts = Options {
            dscp: 18,
            dont_fragment: false,
            ip_id: IpId::Sequential,
            option_order: [8, 4, 3, 2],
            option_padding: OptionPadding::Nop,
            window_scale: Some(5),
            timestamp_tick_ms: 10,
            initial_rto_ms: 1300,
            ..Options::default()
        };
        let start = Instant::now();
        let stream = stack.start_connect(REMOTE, opts).unwrap();
        let receive = || {
            let mut buf = [0; 1500];
            let len = peer.recv(&mut buf).unwrap();
            let ip = Ipv4Packet::new_checked(&buf[..len]).unwrap();
            assert!(ip.verify_checksum());
            assert!(!ip.dont_frag());
            assert_eq!(ip.dscp(), 18);
            assert_eq!(ip.ecn(), 0);
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            assert_eq!(tcp.src_port(), stream.local.port());
            let repr = TcpRepr::parse(
                &tcp,
                &ip.src_addr().into(),
                &ip.dst_addr().into(),
                &ChecksumCapabilities::default(),
            )
            .unwrap();
            assert_eq!(repr.control, TcpControl::Syn);
            assert_eq!(repr.window_scale, Some(5));
            let opts = tcp.options();
            assert_eq!(&opts[..2], &[8, 10]);
            assert_eq!(&opts[10..], &[4, 2, 3, 3, 5, 2, 4, 5, 180, 1]);
            (ip.ident(), repr.timestamp.unwrap().tsval)
        };
        let (id, time) = receive();
        let (next_id, next_time) = receive();
        let elapsed = start.elapsed().as_millis();
        assert!(elapsed >= 1290);
        assert_eq!(next_id, id.wrapping_add(1));
        let ticks = u128::from(next_time.wrapping_sub(time));
        assert!(ticks >= 128 && ticks <= elapsed / 10 + 1);
    }

    #[test]
    fn zero_retries_wakes_waiter_before_connect_deadline() {
        let (stack, peer) = pair(1);
        let mut stream = stack
            .start_connect(
                REMOTE,
                Options {
                    max_retransmissions: Some(0),
                    ..Options::default()
                },
            )
            .unwrap();
        let mut buf = [0; 1500];
        peer.recv(&mut buf).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let waker = Waker::from(Arc::new(Alert(tx)));
        let mut cx = Context::from_waker(&waker);
        assert!(stream.poll_connected(&mut cx).is_pending());
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(stream.poll_connected(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::TimedOut)
        );
        let len = peer.recv(&mut buf).unwrap();
        let ip = Ipv4Packet::new_checked(&buf[..len]).unwrap();
        assert!(TcpPacket::new_checked(ip.payload()).unwrap().rst());
    }

    #[test]
    fn unanswered_syn_is_retransmitted() {
        let (stack, peer) = pair(1);
        let options = Options {
            recv_buffer: 4096,
            initial_window_cap: NonZeroU16::new(8192),
            mss_cap: NonZeroU16::new(1200),
            window_scaling: false,
            ..Default::default()
        };
        let stream = stack.start_connect(REMOTE, options).unwrap();
        let receive = || {
            let mut buf = [0u8; 1500];
            let n = peer.recv(&mut buf).unwrap();
            let ip = Ipv4Packet::new_checked(&buf[..n]).unwrap();
            let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
            let repr = TcpRepr::parse(
                &tcp,
                &ip.src_addr().into(),
                &ip.dst_addr().into(),
                &ChecksumCapabilities::default(),
            )
            .unwrap();
            assert_eq!(repr.control, TcpControl::Syn);
            assert_eq!(repr.window_len, 4096);
            assert_eq!(repr.max_seg_size, Some(1200));
            assert_eq!(repr.window_scale, None);
            assert!(repr.sack_permitted);
            assert_eq!(tcp.src_port(), stream.local.port());
            tcp.seq_number()
        };
        let first = receive();
        let start = Instant::now();
        assert_eq!(receive(), first);
        assert!(start.elapsed() >= Duration::from_millis(500));
    }

    struct Alert(std::sync::mpsc::Sender<()>);
    impl Wake for Alert {
        fn wake(self: Arc<Self>) {
            let _ = self.0.send(());
        }
    }

    #[test]
    fn timeout_wakes_waiter_and_cancellation_releases_capacity() {
        let (stack, _peer) = pair(1);
        let (tx, rx) = std::sync::mpsc::channel();
        let waker = Waker::from(Arc::new(Alert(tx)));
        let mut cx = Context::from_waker(&waker);
        let mut stream = stack
            .start_connect(
                REMOTE,
                Options {
                    connect_timeout_ms: 100,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(stream.poll_connected(&mut cx).is_pending());
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            matches!(stream.poll_connected(&mut cx), Poll::Ready(Err(e)) if e.kind()==io::ErrorKind::TimedOut)
        );
        drop(stream);
        for _ in 0..2 {
            let start = Instant::now();
            loop {
                match stack.start_connect(REMOTE, Options::default()) {
                    Ok(s) => {
                        drop(s);
                        break;
                    }
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            && start.elapsed().as_secs() < 2 =>
                    {
                        std::thread::sleep(Duration::from_millis(1))
                    }
                    _ => panic!("connection slot not reclaimed"),
                }
            }
        }
    }

    #[test]
    fn invalid_options_are_rejected() {
        let base = Options::default();
        for options in [
            Options { dscp: 64, ..base },
            Options {
                dont_fragment: false,
                ..base
            },
            Options {
                option_order: [2, 2, 4, 8],
                ..base
            },
            Options {
                window_scale: Some(15),
                ..base
            },
            Options {
                window_scale: Some(0),
                window_scaling: false,
                ..base
            },
            Options {
                window_scale: Some(14),
                recv_buffer: 8192,
                ..base
            },
            Options {
                timestamp_tick_ms: 0,
                ..base
            },
            Options {
                initial_cwnd_segments: Some(0),
                ..base
            },
            Options {
                initial_cwnd_segments: Some(11),
                ..base
            },
            Options {
                initial_rto_ms: 999,
                ..base
            },
            Options {
                initial_rto_ms: 60001,
                ..base
            },
            Options {
                mss_cap: NonZeroU16::new(47),
                ..Default::default()
            },
            Options {
                hop_limit: 0,
                ..Default::default()
            },
            Options {
                send_buffer: usize::MAX,
                ..Default::default()
            },
            Options {
                recv_buffer: 0,
                ..Default::default()
            },
            Options {
                connect_timeout_ms: 0,
                ..Default::default()
            },
        ] {
            assert!(options.validate().is_err());
        }
    }
}
