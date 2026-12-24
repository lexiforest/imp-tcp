// Wintun exposes a read event, but no event for send-ring capacity.
use crate::device::Link;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};

pub(super) type Notify = Arc<OwnedHandle>;

pub(super) fn pair() -> io::Result<(Notify, Notify)> {
    // Auto-reset prevents lost wakes between unlocking the engine and waiting.
    let h = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    let event = Arc::new(unsafe { OwnedHandle::from_raw_handle(h) });
    Ok((event.clone(), event))
}

pub(super) fn poke(notify: &Notify) {
    unsafe {
        SetEvent(notify.as_raw_handle());
    }
}

pub(super) fn wait(read: &mut Notify, link: &Link, ms: i32) -> io::Result<()> {
    let handles = [read.as_raw_handle(), link.file.read_event()];
    let mut timeout = ms as u32; // -1 maps to INFINITE
    let count = if link.blocked() {
        // Keep the pending datagram and retry without spinning on the read event.
        timeout = timeout.min(1);
        1
    } else if link.remaining == 0 {
        // The packet budget ran out. Drain any remaining packets before waiting.
        return Ok(());
    } else {
        2
    };
    // Both the event and the Wintun session remain live through the wait.
    match unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, timeout) } {
        WAIT_FAILED => Err(io::Error::last_os_error()),
        WAIT_TIMEOUT | WAIT_OBJECT_0 | 1 => Ok(()),
        _ => Err(io::Error::other("unexpected Wintun wait result")),
    }
}
