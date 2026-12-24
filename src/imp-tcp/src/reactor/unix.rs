use crate::device::Link;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
pub(super) use std::os::unix::net::UnixStream as Notify;
pub(super) fn pair() -> io::Result<(Notify, Notify)> {
    let (tx, rx) = Notify::pair()?;
    tx.set_nonblocking(true)?;
    rx.set_nonblocking(true)?;
    Ok((tx, rx))
}
pub(super) fn poke(mut notify: &Notify) {
    while let Err(e) = notify.write(&[1]) {
        if e.kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
}
pub(super) fn wait(read: &mut Notify, link: &Link, ms: i32) -> io::Result<()> {
    let mut fds = [
        libc::pollfd {
            fd: read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: link.file.as_raw_fd(),
            events: if link.blocked() {
                libc::POLLOUT
            } else {
                libc::POLLIN
            },
            revents: 0,
        },
    ];
    // SAFETY: both descriptors and the pollfd array live through this call.
    if unsafe { libc::poll(fds.as_mut_ptr(), 2, ms) } < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(err);
    }
    if fds
        .iter()
        .any(|p| p.revents & (libc::POLLNVAL | libc::POLLERR | libc::POLLHUP) != 0)
    {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    if fds[0].revents & libc::POLLIN != 0 {
        read.read_exact(&mut [0u8; 1])?;
    }
    Ok(())
}
