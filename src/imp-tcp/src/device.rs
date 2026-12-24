//! Nonblocking layer-3 packet I/O. Keep at most one outstanding write, since
//! smoltcp's TxToken cannot report EAGAIN after a packet has been produced.
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::time::Instant;
#[cfg(unix)]
use std::fs::File as PacketIo;
#[cfg(windows)]
mod windows;
use std::io::{self, Read, Write};
use std::net::Ipv4Addr;
#[cfg(windows)]
use windows::Session as PacketIo;
#[cfg(windows)]
pub use windows::open;

#[cfg(target_os = "macos")]
mod macos;

pub fn validate(name: &str, source: Ipv4Addr, host: Option<Ipv4Addr>) -> io::Result<()> {
    #[cfg(windows)]
    windows::validate(name, source, host)?;
    #[cfg(unix)]
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains(['\0', '%', '/']) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(target_os = "macos")]
    macos::validate(name, source, host)?;
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = source;
        if host.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tun_host only applies to macOS utun or Windows Wintun",
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub use macos::open;

#[cfg(target_os = "linux")]
pub fn open(name: &str, _: Ipv4Addr, _: Option<Ipv4Addr>, mtu: u16) -> io::Result<(Link, String)> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let tun = PacketIo::options()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")?;
    // SAFETY: ifreq is a C struct of scalar fields and a union. The name
    // fits with its NUL terminator and the ioctl borrows it synchronously.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, byte) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = byte as libc::c_char;
    }
    req.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
    if unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &mut req) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((Link::new(tun, mtu.into(), &[]), name.to_owned()))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn open(_: &str, _: Ipv4Addr, _: Option<Ipv4Addr>, _: u16) -> io::Result<(Link, String)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TUN requires Linux, macOS or Windows",
    ))
}

pub struct Link {
    pub file: PacketIo,
    mtu: usize,
    prefix: &'static [u8],
    input: Vec<u8>,
    output: Vec<u8>,
    pub remaining: usize,
    error: Option<io::Error>,
}

impl Link {
    pub fn new(file: PacketIo, mtu: usize, prefix: &'static [u8]) -> Self {
        Self {
            file,
            mtu,
            prefix,
            input: vec![0; 65535 + prefix.len()],
            output: Vec::with_capacity(mtu + prefix.len()),
            remaining: 0,
            error: None,
        }
    }

    pub fn blocked(&self) -> bool {
        !self.output.is_empty()
    }

    pub fn flush(&mut self) -> io::Result<()> {
        if let Some(err) = self.error.take() {
            return Err(err);
        }
        if self.blocked() {
            write_packet(&mut self.file, &mut self.output)?;
        }
        Ok(())
    }
}

fn write_packet(file: &mut PacketIo, buf: &mut Vec<u8>) -> io::Result<()> {
    loop {
        match file.write(buf) {
            Ok(n) if n == buf.len() => {
                buf.clear();
                return Ok(());
            }
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

pub struct Rx<'a>(&'a [u8]);
pub struct Tx<'a> {
    file: &'a mut PacketIo,
    output: &'a mut Vec<u8>,
    error: &'a mut Option<io::Error>,
    prefix: &'static [u8],
}

impl phy::RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        // Keep the prefix in the pending buffer so EAGAIN retries the entire datagram.
        self.output.extend_from_slice(self.prefix);
        self.output.resize(self.prefix.len() + len, 0);
        let value = f(&mut self.output[self.prefix.len()..]);
        *self.error = write_packet(self.file, self.output).err();
        value
    }
}

impl Device for Link {
    type RxToken<'a> = Rx<'a>;
    type TxToken<'a> = Tx<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }

    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, Tx<'_>)> {
        if self.remaining == 0 || self.blocked() || self.error.is_some() {
            return None;
        }
        let n = match self.file.read(&mut self.input) {
            Ok(0) => {
                self.error = Some(io::ErrorKind::UnexpectedEof.into());
                return None;
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return None;
            }
            Err(e) => {
                self.error = Some(e);
                return None;
            }
        };
        self.remaining -= 1;
        // utun can also deliver IPv6. Only pass IPv4 frames to smoltcp.
        let packet = self.input[..n].strip_prefix(self.prefix)?;
        Some((
            Rx(packet),
            Tx {
                file: &mut self.file,
                output: &mut self.output,
                error: &mut self.error,
                prefix: self.prefix,
            },
        ))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        if self.blocked() || self.error.is_some() {
            return None;
        }
        Some(Tx {
            file: &mut self.file,
            output: &mut self.output,
            error: &mut self.error,
            prefix: self.prefix,
        })
    }
}
