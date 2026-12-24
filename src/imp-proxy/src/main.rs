//! SOCKS5 control and inbound TCP use Tokio. All outbound connections use
//! the shared smoltcp stack, including when the client supplies a hostname.
use clap::Parser;
use fast_socks5::{
    ReplyError, Socks5Command, server::Socks5ServerProtocol, util::target_addr::TargetAddr,
};
use imptcp::{Options, Stack, Stream};
use serde::Deserialize;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::Semaphore;
use tokio::time::{Duration, timeout};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser)]
#[command(
    version,
    about = "SOCKS5 CONNECT server over imp-tcp (Linux TUN, macOS utun or Windows Wintun, IPv4)"
)]
struct Args {
    /// JSON configuration file.
    #[arg(short, long)]
    config: PathBuf,
    /// Validate configuration and required password variables, then exit.
    #[arg(long)]
    check: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    password_env: String,
    profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    tun: String,
    tun_host: Option<Ipv4Addr>,
    source: Ipv4Addr,
    mtu: u16,
    listen: SocketAddr,
    max_connections: usize,
    #[serde(default)]
    users: HashMap<String, User>,
    #[serde(default)]
    profiles: HashMap<String, Options>,
    #[serde(default)]
    allow_internal: Vec<Ipv4Addr>,
}

struct Service {
    stack: Stack,
    accounts: HashMap<String, (String, Options)>,
    anonymous: Options,
    allow_internal: Vec<Ipv4Addr>,
}

impl Config {
    fn validate(&self) -> Result<HashMap<String, (String, Options)>, Error> {
        if self.users.is_empty() && !self.listen.ip().is_loopback() {
            return Err("non-loopback listeners require authenticated users".into());
        }
        Stack::validate_config(
            &self.tun,
            self.source,
            self.mtu,
            self.max_connections,
            self.tun_host,
        )?;
        for (name, opts) in &self.profiles {
            opts.validate()
                .map_err(|err| format!("invalid profile {name:?} - {err}"))?;
        }
        let mut accounts = HashMap::new();
        for (name, user) in &self.users {
            let options = self
                .profiles
                .get(&user.profile)
                .ok_or("unknown TCP profile")?;
            let password = std::env::var(&user.password_env)
                .map_err(|_| format!("missing password variable {}", user.password_env))?;
            if !(1..=255).contains(&password.len()) || !(1..=255).contains(&name.len()) {
                return Err("SOCKS credentials must be 1 to 255 bytes".into());
            }
            accounts.insert(name.clone(), (password, *options));
        }
        Ok(accounts)
    }
}

fn allowed(addr: SocketAddrV4, exceptions: &[Ipv4Addr]) -> bool {
    let ip = addr.ip();
    let [a, b, ..] = ip.octets();
    if addr.port() == 0 || a == 0 || a >= 224 {
        return false;
    }
    exceptions.contains(ip)
        || !(ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || (a == 100 && (64..128).contains(&b))
            || (a == 198 && (18..=19).contains(&b)))
}

async fn destination(
    target: TargetAddr,
    exceptions: &[Ipv4Addr],
) -> Result<SocketAddrV4, ReplyError> {
    let addr = match target {
        TargetAddr::Ip(SocketAddr::V4(addr)) => addr,
        TargetAddr::Ip(SocketAddr::V6(_)) => return Err(ReplyError::AddressTypeNotSupported),
        TargetAddr::Domain(name, port) => {
            if name.is_empty() {
                return Err(ReplyError::HostUnreachable);
            }
            lookup_host((name.as_str(), port))
                .await
                .map_err(|_| ReplyError::HostUnreachable)?
                .find_map(|addr| match addr {
                    SocketAddr::V4(v4) => Some(v4),
                    _ => None,
                })
                .ok_or(ReplyError::HostUnreachable)?
        }
    };
    // Check the resolved address, and dial that same address without a second DNS lookup.
    allowed(addr, exceptions)
        .then_some(addr)
        .ok_or(ReplyError::ConnectionNotAllowed)
}

fn connect_error(err: io::Error) -> ReplyError {
    match err.kind() {
        io::ErrorKind::ConnectionRefused => ReplyError::ConnectionRefused,
        io::ErrorKind::NetworkUnreachable => ReplyError::NetworkUnreachable,
        io::ErrorKind::TimedOut => ReplyError::ConnectionTimeout,
        io::ErrorKind::HostUnreachable => ReplyError::HostUnreachable,
        _ => ReplyError::GeneralFailure,
    }
}

impl Service {
    async fn handshake(&self, socket: TcpStream) -> Result<(TcpStream, Stream), Error> {
        let (protocol, options) = if self.accounts.is_empty() {
            (
                Socks5ServerProtocol::accept_no_auth(socket).await?,
                self.anonymous,
            )
        } else {
            let (p, selected) =
                Socks5ServerProtocol::accept_password_auth(socket, |user, password| {
                    self.accounts
                        .get(&user)
                        .and_then(|(expected, options)| (password == *expected).then_some(*options))
                })
                .await?;
            (p, selected.ok_or("authentication failed")?)
        };
        let (protocol, command, target) = protocol.read_command().await?;
        if !matches!(command, Socks5Command::TCPConnect) {
            protocol
                .reply_error(&ReplyError::CommandNotSupported)
                .await?;
            return Err("only CONNECT is supported".into());
        }
        let dial = async {
            let addr = destination(target, &self.allow_internal).await?;
            self.stack
                .connect(addr, options)
                .await
                .map_err(connect_error)
        };
        let deadline = Duration::from_millis(options.connect_timeout_ms.into());
        let outbound = match timeout(deadline, dial)
            .await
            .unwrap_or(Err(ReplyError::ConnectionTimeout))
        {
            Ok(s) => s,
            Err(reason) => {
                protocol.reply_error(&reason).await?;
                return Err(reason.into());
            }
        };
        let inbound = protocol
            .reply_success(SocketAddr::V4(outbound.local_addr()))
            .await?;
        Ok((inbound, outbound))
    }

    async fn serve(&self, socket: TcpStream) -> Result<(), Error> {
        let longest = self
            .accounts
            .values()
            .map(|(_, o)| o.connect_timeout_ms)
            .max()
            .unwrap_or(self.anonymous.connect_timeout_ms);
        let budget = Duration::from_secs(10) + Duration::from_millis(longest.into());
        let (mut inbound, mut outbound) = timeout(budget, self.handshake(socket)).await??;
        tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await?;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args = Args::parse();
    let config: Config = serde_json::from_slice(&std::fs::read(args.config)?)?;
    let accounts = config.validate()?;
    if args.check {
        println!("Configuration valid");
        return Ok(());
    }
    let permits = Arc::new(Semaphore::new(config.max_connections));
    let service = Arc::new(Service {
        stack: Stack::open_with_host(
            &config.tun,
            config.source,
            config.mtu,
            config.max_connections,
            config.tun_host,
        )?,
        accounts,
        anonymous: config.profiles.get("default").copied().unwrap_or_default(),
        allow_internal: config.allow_internal,
    });
    let listener = TcpListener::bind(config.listen).await?;
    eprintln!(
        "SOCKS5 listening on {} via {}",
        listener.local_addr()?,
        service.stack.interface_name()
    );
    let shutdown = tokio::signal::ctrl_c();
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            _ = &mut shutdown => break,
            permit = permits.clone().acquire_owned() => permit?,
        };
        let (socket, _) = tokio::select! {
            _ = &mut shutdown => break,
            result = listener.accept() => result?,
        };
        let service = service.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(err) = service.serve(socket).await {
                eprintln!("SOCKS5 session ended: {err}");
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_targets_require_exact_exception() {
        let addr = "10.1.1.1:80".parse().unwrap();
        assert!(!allowed(addr, &[]));
        assert!(!allowed(addr, &[Ipv4Addr::LOCALHOST]));
        assert!(allowed(addr, &[*addr.ip()]));
        assert!(!allowed("169.254.169.254:80".parse().unwrap(), &[]));
        assert!(!allowed("224.0.0.1:80".parse().unwrap(), &[]));
    }

    #[test]
    fn validate_profiles_before_opening_the_tun() {
        let mut config: Config = serde_json::from_str(
            r#"{
            "tun":"utun","source":"192.0.2.2","mtu":1500,
            "listen":"127.0.0.1:1080","max_connections":16,
            "profiles":{"custom":{"dont_fragment":false,"ip_id":"sequential",
                "option_order":[3,2,4,8],"option_padding":"nop","window_scale":0,
                "initial_cwnd_segments":2,"initial_rto_ms":1200,"max_retransmissions":0}}
        }"#,
        )
        .unwrap();
        assert!(config.validate().is_ok());
        assert_eq!(config.profiles["custom"].window_scale, Some(0));
        assert_eq!(config.profiles["custom"].max_retransmissions, Some(0));
        config.profiles.get_mut("custom").unwrap().option_order = [2, 2, 3, 4];
        let msg = config.validate().unwrap_err().to_string();
        assert!(msg.contains("custom") && msg.contains("option_order"));
        assert!(serde_json::from_str::<Options>(r#"{"option_order":[2,3]}"#).is_err());
        assert!(serde_json::from_str::<Options>(r#"{"max_retransmissions":256}"#).is_err());
    }

    #[test]
    fn require_auth_outside_loopback() {
        let mut config: Config = serde_json::from_str(
            r#"{
            "tun":"utun","source":"192.0.2.2","mtu":1500,
            "listen":"0.0.0.0:1080","max_connections":16
        }"#,
        )
        .unwrap();
        assert!(config.validate().is_err());
        config.listen = "127.0.0.1:1080".parse().unwrap();
        assert!(config.validate().is_ok());
    }
}
