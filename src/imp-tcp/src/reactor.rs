use crate::{Options, device::Link};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket, State};
use smoltcp::time::Instant as Tick;
use smoltcp::wire::{HardwareAddress, IpCidr};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
#[cfg(unix)]
#[path = "reactor/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "reactor/windows.rs"]
mod platform;
use std::sync::{Arc, Mutex};
use std::task::Waker;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub(super) struct Flow {
    pub handle: SocketHandle,
    pub connecting: Option<Instant>,
    pub error: Option<io::ErrorKind>,
    pub reader: Option<Waker>,
    pub writer: Option<Waker>,
    released: Option<Instant>,
    idle: Duration,
    pub last_io: Instant,
}

pub(super) struct Engine {
    iface: Interface,
    pub sockets: SocketSet<'static>,
    pub flows: HashMap<u16, Flow>,
    source: Ipv4Addr,
    next_port: u16,
    limit: usize,
    sleeping: bool,
    stopped: bool,
    failure: Option<i32>,
}

impl Engine {
    pub fn connect(&mut self, remote: SocketAddrV4, options: Options) -> io::Result<SocketAddrV4> {
        if self.flows.len() >= self.limit {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let port = loop {
            let port = self.next_port;
            self.next_port = self.next_port.wrapping_add(1).max(32768);
            if !self.flows.contains_key(&port) {
                break port;
            }
        };
        let local = SocketAddrV4::new(self.source, port);
        let mut sock = options.socket();
        sock.connect(
            self.iface.context(),
            (*remote.ip(), remote.port()),
            (self.source, port),
        )
        .map_err(|_| io::ErrorKind::AddrNotAvailable)?;
        self.flows.insert(
            port,
            Flow {
                handle: self.sockets.add(sock),
                connecting: Some(
                    Instant::now() + Duration::from_millis(options.connect_timeout_ms.into()),
                ),
                reader: None,
                writer: None,
                error: None,
                released: None,
                idle: Duration::from_millis(options.idle_timeout_ms.into()),
                last_io: Instant::now(),
            },
        );
        Ok(local)
    }

    pub fn release(&mut self, port: u16) {
        let flow = self.flows.get_mut(&port).unwrap();
        flow.reader = None;
        flow.writer = None;
        let sock = self.sockets.get_mut::<Socket>(flow.handle);
        if flow.connecting.is_some() || sock.can_recv() {
            sock.abort();
        } else {
            sock.close();
        }
        flow.released = Some(Instant::now() + Duration::from_secs(30));
    }

    fn dispatch(&mut self, now: Instant, wake: &mut Vec<Waker>) -> Option<Instant> {
        let mut deadline = None;
        let mut schedule = |t| deadline = Some(deadline.map_or(t, |d: Instant| d.min(t)));
        self.flows.retain(|_, flow| {
            let sock = self.sockets.get_mut::<Socket>(flow.handle);
            if let Some(end) = flow.released {
                if sock.state() == State::Closed {
                    self.sockets.remove(flow.handle);
                    return false;
                }
                if now >= end || sock.can_recv() {
                    sock.abort();
                    schedule(now);
                } else {
                    schedule(end);
                }
                return true;
            }
            if sock.retry_exhausted() {
                flow.error = Some(io::ErrorKind::TimedOut);
                flow.connecting = None;
            }
            if let Some(end) = flow.connecting {
                if sock.state() == State::Closed {
                    flow.error = Some(io::ErrorKind::ConnectionRefused);
                } else if !sock.may_send() && now >= end {
                    flow.error = Some(io::ErrorKind::TimedOut);
                    sock.abort();
                    schedule(now);
                } else if !sock.may_send() {
                    schedule(end);
                    return true;
                }
                flow.connecting = None;
                flow.last_io = now;
            }
            if !flow.idle.is_zero() && flow.error.is_none() && sock.is_open() {
                let end = flow.last_io + flow.idle;
                if now >= end {
                    flow.error = Some(io::ErrorKind::TimedOut);
                    sock.abort();
                    schedule(now);
                } else {
                    schedule(end);
                }
            }
            if sock.can_recv() || !sock.may_recv() {
                wake.extend(flow.reader.take());
            }
            if sock.can_send() || !sock.may_send() {
                wake.extend(flow.writer.take());
            }
            true
        });
        deadline
    }
}

pub(super) struct Worker {
    pub name: String,
    state: Arc<Mutex<Engine>>,
    notify: platform::Notify,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    pub fn start(mut link: Link, name: String, source: Ipv4Addr, limit: usize) -> io::Result<Self> {
        let mut config = Config::new(HardwareAddress::Ip);
        let mut seed = [0; 8];
        getrandom::fill(&mut seed).map_err(io::Error::other)?;
        config.random_seed = u64::from_ne_bytes(seed);
        let mut iface = Interface::new(config, &mut link, Tick::ZERO);
        iface.update_ip_addrs(|ips| {
            ips.push(IpCidr::new(source.into(), 32)).unwrap();
        });
        let state = Arc::new(Mutex::new(Engine {
            iface,
            source,
            limit,
            next_port: u16::from_ne_bytes([seed[0], seed[1]]) | 32768,
            sockets: SocketSet::new(vec![]),
            flows: HashMap::new(),
            sleeping: false,
            stopped: false,
            failure: None,
        }));
        let (notify, read) = platform::pair()?;
        let shared = state.clone();
        let thread = thread::Builder::new()
            .name("imp-tcp".into())
            .spawn(move || {
                if let Err(err) = run(&shared, link, read) {
                    let mut wake = Vec::new();
                    {
                        let mut e = shared.lock().unwrap();
                        e.failure = Some(err.raw_os_error().unwrap_or(libc::EIO));
                        for flow in e.flows.values_mut() {
                            wake.extend(flow.reader.take());
                            wake.extend(flow.writer.take());
                        }
                    }
                    for w in wake {
                        w.wake();
                    }
                }
            })?;
        Ok(Self {
            name,
            state,
            notify,
            thread: Some(thread),
        })
    }

    pub fn with<T>(&self, op: impl FnOnce(&mut Engine) -> io::Result<T>) -> io::Result<T> {
        let mut engine = self.state.lock().unwrap();
        if let Some(errno) = engine.failure {
            return Err(io::Error::from_raw_os_error(errno));
        }
        let value = op(&mut engine)?;
        // One wake per sleep cycle, irrespective of the number of app writes.
        if std::mem::take(&mut engine.sleeping) {
            self.poke();
        }
        Ok(value)
    }

    fn poke(&self) {
        platform::poke(&self.notify);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.state.lock().unwrap().stopped = true;
        self.poke();
        if let Some(thread) = self.thread.take()
            && thread.thread().id() != thread::current().id()
        {
            let _ = thread.join();
        }
    }
}

fn run(state: &Mutex<Engine>, mut link: Link, mut read: platform::Notify) -> io::Result<()> {
    let start = Instant::now();
    let mut wake = Vec::new();
    loop {
        let timeout = {
            let mut engine = state.lock().unwrap();
            let e = &mut *engine;
            let now = Instant::now();
            let tick = Tick::from_micros(now.duration_since(start).as_micros() as i64);
            // The last stream can queue data and FIN immediately before the
            // stack drops. Give egress one final nonblocking poll without
            // accepting new traffic or waiting for acknowledgments.
            link.remaining = if e.stopped { 0 } else { 64 };
            link.flush()?;
            e.iface.poll(tick, &mut link, &mut e.sockets);
            link.flush()?;
            if e.stopped {
                return Ok(());
            }
            let mut deadline = e.dispatch(now, &mut wake);
            if !link.blocked()
                && let Some(delay) = e.iface.poll_delay(tick, &e.sockets)
            {
                let next = now + Duration::from_micros(delay.total_micros());
                deadline = Some(deadline.map_or(next, |d| d.min(next)));
            }
            e.sleeping = true;
            deadline
        };
        // Never invoke an executor's wake implementation under the engine lock.
        for w in wake.drain(..) {
            w.wake();
        }
        let ms = timeout.map_or(-1, |t| {
            t.saturating_duration_since(Instant::now())
                .as_micros()
                .div_ceil(1000)
                .min(i32::MAX as u128) as i32
        });
        platform::wait(&mut read, &link, ms)?;
    }
}
