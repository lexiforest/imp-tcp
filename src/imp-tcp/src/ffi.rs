//! C callers get an opaque stream and a pollable readiness notification handle.
//! All pointer validity and ownership requirements are in the generated header.
use crate::{Congestion, IpId, OptionPadding, Options, Stack, Stream};
use std::ffi::{CStr, c_char, c_int};
use std::io;
use std::net::Ipv4Addr;
#[cfg(windows)]
use std::net::UdpSocket as Notification;
use std::num::NonZeroU16;
#[cfg(not(windows))]
use std::os::fd::AsRawFd;
#[cfg(not(windows))]
use std::os::unix::net::UnixDatagram as Notification;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

pub struct ImpStack(Stack);
pub struct ImpStream {
    inner: Stream,
    notify: Notification,
    waker: Waker,
}

struct Signal(Notification);
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        // A full queue already contains a wakeup.
        while let Err(e) = self.0.send(&[1]) {
            if e.kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
    }
}

/// Initialize via imp_default_options. Zero disables keepalive or ACK delay.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImpOptions {
    pub recv_buffer: u32,
    pub send_buffer: u32,
    pub connect_timeout_ms: u32,
    pub keepalive_ms: u32,
    /// Maximum time between successful application reads/writes. 0 disables.
    pub idle_timeout_ms: u32,
    pub ack_delay_ms: u16,
    pub hop_limit: u8,
    pub nodelay: u8,
    pub timestamps: u8,
    /// 0 = CUBIC, 1 = Reno.
    pub congestion: u8,
}

#[unsafe(no_mangle)]
pub extern "C" fn imp_default_options() -> ImpOptions {
    let o = Options::default();
    ImpOptions {
        recv_buffer: o.recv_buffer as u32,
        send_buffer: o.send_buffer as u32,
        connect_timeout_ms: o.connect_timeout_ms,
        keepalive_ms: o.keepalive_ms,
        idle_timeout_ms: o.idle_timeout_ms,
        ack_delay_ms: o.ack_delay_ms,
        hop_limit: o.hop_limit,
        nodelay: o.nodelay.into(),
        timestamps: o.timestamps.into(),
        congestion: match o.congestion {
            Congestion::Cubic => 0,
            Congestion::Reno => 1,
        },
    }
}

/// Initialize via imp_default_handshake_options. Flags accept 0 or 1.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImpHandshakeOptions {
    /// Advertised MSS cap in bytes. 0 selects automatic, otherwise minimum 48.
    pub mss_cap: u16,
    /// SYN receive window cap in bytes. 0 selects automatic.
    pub initial_window_cap: u16,
    pub sack: u8,
    pub window_scaling: u8,
}

#[unsafe(no_mangle)]
pub extern "C" fn imp_default_handshake_options() -> ImpHandshakeOptions {
    let o = Options::default();
    ImpHandshakeOptions {
        mss_cap: o.mss_cap.map_or(0, NonZeroU16::get),
        initial_window_cap: o.initial_window_cap.map_or(0, NonZeroU16::get),
        sack: o.sack.into(),
        window_scaling: o.window_scaling.into(),
    }
}

/// Initialize via imp_default_profile. See CONFIG.md for ranges.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImpProfile {
    pub options: ImpOptions,
    pub handshake: ImpHandshakeOptions,
    pub dscp: u8,
    pub dont_fragment: u8,
    /// 0 = zero, 1 = sequential. Use sequential when DF is clear.
    pub ip_id: u8,
    /// 255 = automatic. Explicit shift 0 through 14.
    pub window_scale: u8,
    pub timestamp_tick_ms: u16,
    /// Permutation of TCP option kinds 2, 3, 4, 8.
    pub option_order: [u8; 4],
    /// 0 = zero, 1 = NOP, 2 = aligned, 3 = aligned_sack.
    pub option_padding: u8,
    /// 0 = controller default.
    pub initial_cwnd_segments: u8,
    pub initial_rto_ms: u32,
    /// 65535 = unlimited. 0 through 255 = retries without ACK progress.
    pub max_retransmissions: u16,
}

#[unsafe(no_mangle)]
pub extern "C" fn imp_default_profile() -> ImpProfile {
    let o = Options::default();
    ImpProfile {
        options: imp_default_options(),
        handshake: imp_default_handshake_options(),
        dscp: o.dscp,
        dont_fragment: o.dont_fragment.into(),
        ip_id: (o.ip_id == IpId::Sequential).into(),
        window_scale: o.window_scale.unwrap_or(u8::MAX),
        timestamp_tick_ms: o.timestamp_tick_ms,
        option_order: o.option_order,
        option_padding: (o.option_padding == OptionPadding::Nop).into(),
        initial_cwnd_segments: o.initial_cwnd_segments.unwrap_or(0),
        initial_rto_ms: o.initial_rto_ms,
        max_retransmissions: o.max_retransmissions.map_or(u16::MAX, u16::from),
    }
}

impl TryFrom<ImpProfile> for Options {
    type Error = io::Error;
    fn try_from(p: ImpProfile) -> io::Result<Self> {
        let (o, h) = (p.options, p.handshake);
        if [
            o.nodelay,
            o.timestamps,
            o.congestion,
            h.sack,
            h.window_scaling,
            p.dont_fragment,
            p.ip_id,
        ]
        .into_iter()
        .any(|v| v > 1)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            recv_buffer: o.recv_buffer as usize,
            send_buffer: o.send_buffer as usize,
            connect_timeout_ms: o.connect_timeout_ms,
            keepalive_ms: o.keepalive_ms,
            idle_timeout_ms: o.idle_timeout_ms,
            ack_delay_ms: o.ack_delay_ms,
            hop_limit: o.hop_limit,
            nodelay: o.nodelay != 0,
            timestamps: o.timestamps != 0,
            mss_cap: NonZeroU16::new(h.mss_cap),
            initial_window_cap: NonZeroU16::new(h.initial_window_cap),
            sack: h.sack != 0,
            window_scaling: h.window_scaling != 0,
            congestion: if o.congestion == 0 {
                Congestion::Cubic
            } else {
                Congestion::Reno
            },
            dscp: p.dscp,
            dont_fragment: p.dont_fragment != 0,
            ip_id: if p.ip_id == 0 {
                IpId::Zero
            } else {
                IpId::Sequential
            },
            window_scale: (p.window_scale != u8::MAX).then_some(p.window_scale),
            timestamp_tick_ms: p.timestamp_tick_ms,
            option_order: p.option_order,
            option_padding: match p.option_padding {
                0 => OptionPadding::Zero,
                1 => OptionPadding::Nop,
                2 => OptionPadding::Aligned,
                3 => OptionPadding::AlignedSack,
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            },
            ecn: false,
            ecn_syn_retries: 0,
            syn_ect: false,
            whole_mss_window: false,
            randomize_timestamp: false,
            initial_cwnd_segments: (p.initial_cwnd_segments != 0)
                .then_some(p.initial_cwnd_segments),
            initial_rto_ms: p.initial_rto_ms,
            max_retransmissions: match p.max_retransmissions {
                u16::MAX => None,
                n => Some(u8::try_from(n).map_err(|_| io::ErrorKind::InvalidInput)?),
            },
        })
    }
}

fn errno(e: io::Error) -> c_int {
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        return -code;
    }
    // C callers expect errno, not Win32 error or WSA codes.
    -(match e.kind() {
        io::ErrorKind::TimedOut => libc::ETIMEDOUT,
        io::ErrorKind::ConnectionRefused => libc::ECONNREFUSED,
        io::ErrorKind::AddrInUse => libc::EADDRINUSE,
        io::ErrorKind::AddrNotAvailable => libc::EADDRNOTAVAIL,
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::NotFound => libc::ENOENT,
        io::ErrorKind::InvalidInput => libc::EINVAL,
        io::ErrorKind::Unsupported => libc::ENOTSUP,
        io::ErrorKind::BrokenPipe => libc::EPIPE,
        io::ErrorKind::ConnectionReset => libc::ECONNRESET,
        io::ErrorKind::NotConnected => libc::ENOTCONN,
        io::ErrorKind::WouldBlock => libc::ENOBUFS,
        _ => libc::EIO,
    })
}

fn result(poll: Poll<io::Result<usize>>) -> isize {
    match poll {
        Poll::Ready(Ok(n)) => n as isize,
        Poll::Ready(Err(e)) => errno(e) as isize,
        Poll::Pending => -libc::EAGAIN as isize,
    }
}

unsafe fn output<T>(out: *mut *mut T, make: impl FnOnce() -> io::Result<T>) -> c_int {
    if out.is_null() {
        return -libc::EINVAL;
    };
    unsafe { out.write(std::ptr::null_mut()) };
    match make() {
        Ok(value) => {
            unsafe { out.write(Box::into_raw(Box::new(value))) };
            0
        }
        Err(e) => errno(e),
    }
}

/// Open a Linux TUN or create a macOS utun or Windows Wintun with host endpoint 192.0.2.1.
/// tun is a NUL-terminated name. On macOS "utun" selects a free unit.
/// IPv4 addresses are integers in host byte order (e.g. 0x0a000002).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_stack_open(
    tun: *const c_char,
    source: u32,
    mtu: u16,
    limit: u32,
    out: *mut *mut ImpStack,
) -> c_int {
    if tun.is_null() {
        return -libc::EINVAL;
    }
    let Ok(name) = unsafe { CStr::from_ptr(tun) }.to_str() else {
        return -libc::EINVAL;
    };
    unsafe {
        output(out, || {
            Stack::open(name, Ipv4Addr::from(source), mtu, limit as usize).map(ImpStack)
        })
    }
}

/// Release a stack handle. Live streams retain the worker until closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_stack_close(stack: *mut ImpStack) {
    if !stack.is_null() {
        drop(unsafe { Box::from_raw(stack) });
    }
}

/// Start an asynchronous connection. Port is in host byte order.
/// On success call imp_connected before reading or writing.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_connect(
    stack: *const ImpStack,
    address: u32,
    port: u16,
    options: ImpOptions,
    out: *mut *mut ImpStream,
) -> c_int {
    unsafe {
        imp_connect_with_handshake(
            stack,
            address,
            port,
            options,
            imp_default_handshake_options(),
            out,
        )
    }
}

/// Same as imp_connect with per-connection handshake settings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_connect_with_handshake(
    stack: *const ImpStack,
    address: u32,
    port: u16,
    options: ImpOptions,
    handshake: ImpHandshakeOptions,
    out: *mut *mut ImpStream,
) -> c_int {
    let profile = ImpProfile {
        options,
        handshake,
        ..imp_default_profile()
    };
    unsafe { imp_connect_profile(stack, address, port, profile, out) }
}

/// Start an asynchronous connection with a complete profile, copied by value.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_connect_profile(
    stack: *const ImpStack,
    address: u32,
    port: u16,
    profile: ImpProfile,
    out: *mut *mut ImpStream,
) -> c_int {
    unsafe { connect_options(stack, address, port, Options::try_from(profile), out) }
}

/// Same as imp_connect with the measured macOS IPv4 handshake preset.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_connect_macos(
    stack: *const ImpStack,
    address: u32,
    port: u16,
    out: *mut *mut ImpStream,
) -> c_int {
    unsafe { connect_options(stack, address, port, Ok(Options::macos()), out) }
}

/// Same as imp_connect with the measured Windows Server 2022 IPv4 handshake preset.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_connect_windows_2022(
    stack: *const ImpStack,
    address: u32,
    port: u16,
    out: *mut *mut ImpStream,
) -> c_int {
    unsafe { connect_options(stack, address, port, Ok(Options::windows_2022()), out) }
}

/// Same as imp_connect with the measured Windows Server 2025 IPv4 handshake preset.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_connect_windows_2025(
    stack: *const ImpStack,
    address: u32,
    port: u16,
    out: *mut *mut ImpStream,
) -> c_int {
    unsafe { connect_options(stack, address, port, Ok(Options::windows_2025()), out) }
}

unsafe fn connect_options(
    stack: *const ImpStack,
    address: u32,
    port: u16,
    options: io::Result<Options>,
    out: *mut *mut ImpStream,
) -> c_int {
    let Some(stack) = (unsafe { stack.as_ref() }) else {
        return -libc::EINVAL;
    };
    let make = || {
        let options = options?;
        #[cfg(unix)]
        let (notify, tx) = Notification::pair()?;
        #[cfg(windows)]
        let (notify, tx) = {
            // Connected loopback sockets give curl a pollable SOCKET without
            // truncating a HANDLE or exposing a public listener.
            let rx = Notification::bind((Ipv4Addr::LOCALHOST, 0))?;
            let tx = Notification::bind((Ipv4Addr::LOCALHOST, 0))?;
            rx.connect(tx.local_addr()?)?;
            tx.connect(rx.local_addr()?)?;
            (rx, tx)
        };
        notify.set_nonblocking(true)?;
        tx.set_nonblocking(true)?;
        let inner = stack.0.start_connect(
            std::net::SocketAddrV4::new(Ipv4Addr::from(address), port),
            options,
        )?;
        Ok(ImpStream {
            inner,
            notify,
            waker: Waker::from(Arc::new(Signal(tx))),
        })
    };
    unsafe { output(out, make) }
}

/// Return the local TCP port in host byte order.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_local_port(stream: *const ImpStream) -> c_int {
    unsafe { stream.as_ref() }.map_or(-libc::EINVAL, |s| s.inner.local_addr().port().into())
}

/// Borrowed Winsock SOCKET. Wait for readability, drain, and retry pending I/O.
/// Returns INVALID_SOCKET for a null stream. Never close the socket.
#[cfg(windows)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_notify_socket(stream: *const ImpStream) -> usize {
    unsafe { stream.as_ref() }.map_or(usize::MAX, |s| s.notify.as_raw_socket() as usize)
}

/// Borrowed notification FD. Monitor POLLIN only. After -EAGAIN, wait,
/// call imp_drain, then retry all pending operations. Never close this FD.
#[cfg(not(windows))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_notify_fd(stream: *const ImpStream) -> c_int {
    unsafe { stream.as_ref() }.map_or(-libc::EINVAL, |s| s.notify.as_raw_fd())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_drain(stream: *const ImpStream) -> c_int {
    let Some(s) = (unsafe { stream.as_ref() }) else {
        return -libc::EINVAL;
    };
    loop {
        match s.notify.recv(&mut [0]) {
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return 0,
            Err(e) => return errno(e),
        }
    }
}

/// 0 when established, -EAGAIN while pending, or another negative errno.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_connected(stream: *mut ImpStream) -> c_int {
    let Some(s) = (unsafe { stream.as_mut() }) else {
        return -libc::EINVAL;
    };
    result(
        s.inner
            .poll_connected(&mut Context::from_waker(&s.waker))
            .map_ok(|_| 0),
    ) as c_int
}

/// Returns bytes read, 0 on EOF or a negative errno. buf must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_recv(stream: *mut ImpStream, buf: *mut u8, len: usize) -> isize {
    let Some(s) = (unsafe { stream.as_mut() }) else {
        return -(libc::EINVAL as isize);
    };
    if len == 0 {
        return 0;
    }
    if buf.is_null() || len > isize::MAX as usize {
        return -(libc::EINVAL as isize);
    }
    let bytes = unsafe { std::slice::from_raw_parts_mut(buf, len) };
    result(s.inner.poll_recv(&mut Context::from_waker(&s.waker), bytes))
}

/// Returns bytes accepted or a negative errno. buf must be readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_send(stream: *mut ImpStream, buf: *const u8, len: usize) -> isize {
    let Some(s) = (unsafe { stream.as_mut() }) else {
        return -(libc::EINVAL as isize);
    };
    if len == 0 {
        return 0;
    }
    if buf.is_null() || len > isize::MAX as usize {
        return -(libc::EINVAL as isize);
    }
    let bytes = unsafe { std::slice::from_raw_parts(buf, len) };
    result(s.inner.poll_send(&mut Context::from_waker(&s.waker), bytes))
}

/// Half-close the send direction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_shutdown_write(stream: *mut ImpStream) -> c_int {
    let Some(s) = (unsafe { stream.as_mut() }) else {
        return -libc::EINVAL;
    };
    s.inner.shutdown_write().map_or_else(errno, |_| 0)
}

/// Cancel a pending connect or release an established stream.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn imp_close(stream: *mut ImpStream) {
    if !stream.is_null() {
        drop(unsafe { Box::from_raw(stream) });
    }
}
