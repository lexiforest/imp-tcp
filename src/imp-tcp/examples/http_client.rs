//! One HTTP/1.1 GET over imp-tcp. Only the response body goes to stdout.
use http::{HeaderMap, Request, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::{body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use imptcp::{Options, Stack};
use std::env;
use std::net::{SocketAddr, ToSocketAddrs};
use tokio::io::{self, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

// Report the client and build platform independently of the selected TCP profile.
#[cfg(target_os = "macos")]
const USER_AGENT: &str = concat!(
    "imp-tcp/",
    env!("CARGO_PKG_VERSION"),
    " (Macintosh; Mac OS X)"
);
#[cfg(target_os = "linux")]
const USER_AGENT: &str = concat!("imp-tcp/", env!("CARGO_PKG_VERSION"), " (Linux)");
#[cfg(windows)]
const USER_AGENT: &str = concat!("imp-tcp/", env!("CARGO_PKG_VERSION"), " (Windows)");
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const USER_AGENT: &str = concat!("imp-tcp/", env!("CARGO_PKG_VERSION"));

struct Target {
    host: String,
    port: u16,
    tls: bool,
    request: Request<Empty<Bytes>>,
}

fn parse_url(url: &str) -> Result<Target> {
    // Fragments are for the client only.
    let uri: Uri = url.split('#').next().unwrap().parse()?;
    let (tls, default_port) = match uri.scheme_str() {
        Some("http") => (false, 80),
        Some("https") => (true, 443),
        _ => return Err("expected an http:// or https:// URL".into()),
    };
    let authority = uri.authority().ok_or("missing host")?;
    let host = authority.host();
    if host.is_empty() || authority.as_str().contains('@') || host.starts_with('[') {
        return Err("expected a hostname or IPv4 address without credentials".into());
    }
    let port = match authority.port_u16() {
        Some(0) => return Err("invalid port".into()),
        Some(port) => port,
        None if authority.as_str() == host => default_port,
        None => return Err("invalid port".into()),
    };
    let path = uri.path_and_query().ok_or("missing HTTP request target")?;
    let request = Request::get(path.to_string())
        .header(header::HOST, authority.as_str())
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::CONNECTION, "close")
        .body(Empty::new())?;
    Ok(Target {
        host: host.into(),
        port,
        tls,
        request,
    })
}

fn tls_connector() -> Result<TlsConnector> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = env::var_os("SSL_CERT_FILE") {
        for cert in CertificateDer::pem_file_iter(path)? {
            roots.add(cert?)?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(std::sync::Arc::new(config)))
}

fn log_headers(headers: &HeaderMap) {
    for (name, value) in headers {
        eprintln!("{name}: {}", value.as_bytes().escape_ascii());
    }
    eprintln!();
}

async fn get(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    request: Request<Empty<Bytes>>,
    mut output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let (mut sender, connection) = http1::Builder::new()
        .title_case_headers(true)
        .handshake(TokioIo::new(stream))
        .await?;
    // Hyper handles HTTP framing on the already connected imp-tcp stream.
    let receive = async move {
        let response = sender.send_request(request).await?;
        eprintln!("{:?} {}", response.version(), response.status());
        log_headers(response.headers());
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            let frame = frame?;
            if let Some(data) = frame.data_ref() {
                output.write_all(data).await?;
            } else if let Some(trailers) = frame.trailers_ref() {
                log_headers(trailers);
            }
        }
        output.flush().await?;
        Result::Ok(())
    };
    tokio::try_join!(async { connection.await.map_err(Into::into) }, receive)?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let (Some(url), None) = (args.next(), args.next()) else {
        return Err("usage: http_client <http://... or https://...>".into());
    };
    let target = parse_url(&url)?;
    let options = match env::var("IMP_TCP_PROFILE").as_deref() {
        Ok("macos") => Options::macos(),
        Ok("windows-2022") => Options::windows_2022(),
        Ok("windows-2025") => Options::windows_2025(),
        Ok("default") => Options::default(),
        Err(env::VarError::NotPresent) if cfg!(target_os = "macos") => Options::macos(),
        Err(env::VarError::NotPresent) if cfg!(windows) => Options::windows_2025(),
        Err(env::VarError::NotPresent) => Options::default(),
        _ => {
            return Err(
                "IMP_TCP_PROFILE must be macos, windows-2022, windows-2025 or default".into(),
            );
        }
    };
    // DNS uses the host resolver. Both protocols use the same TUN stack.
    let remote = (target.host.as_str(), target.port)
        .to_socket_addrs()?
        .find_map(|addr| match addr {
            SocketAddr::V4(v4) => Some(v4),
            SocketAddr::V6(_) => None,
        })
        .ok_or("host has no IPv4 address")?;
    let default_tun = if cfg!(target_os = "macos") {
        "utun"
    } else {
        "imp0"
    };
    let tun = env::var("IMP_TUN").unwrap_or_else(|_| default_tun.into());
    let host = env::var("IMP_TUN_HOST")
        .ok()
        .map(|s| s.parse())
        .transpose()?;
    let source = env::var("IMP_SOURCE").unwrap_or_else(|_| "192.0.2.2".into());
    let mtu = env::var("IMP_MTU").unwrap_or_else(|_| "1500".into());
    let stack = Stack::open_with_host(&tun, source.parse()?, mtu.parse()?, 1, host)?;
    #[cfg(target_os = "macos")]
    eprintln!("Using {} for {source}", stack.interface_name());
    let stream = stack.connect(remote, options).await?;

    if target.tls {
        let name = ServerName::try_from(target.host)?;
        let tls = tls_connector()?.connect(name, stream).await?;
        get(tls, target.request, io::stdout()).await
    } else {
        get(stream, target.request, io::stdout()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "uses an elevated, temporary Wintun adapter"]
    async fn wintun_http() -> Result<()> {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let source = "192.0.2.2".parse()?;
        let stack = Stack::open("imp-http", source, 1500, 1)?;
        let listener = tokio::net::TcpListener::bind("192.0.2.1:0").await?;
        let SocketAddr::V4(remote) = listener.local_addr()? else {
            unreachable!()
        };
        let mut body = vec![];
        let client = async {
            let target = parse_url(&format!("http://{remote}/test"))?;
            let stream = stack.connect(remote, Options::windows_2025()).await?;
            get(stream, target.request, &mut body).await
        };
        let server = async {
            let (mut socket, peer) = listener.accept().await?;
            assert_eq!(peer.ip(), source);
            let mut lines = BufReader::new(&mut socket).lines();
            assert_eq!(
                lines.next_line().await?.as_deref(),
                Some("GET /test HTTP/1.1")
            );
            while lines.next_line().await?.is_some_and(|s| !s.is_empty()) {}
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await?;
            socket.shutdown().await?;
            Result::Ok(())
        };
        tokio::try_join!(client, server)?;
        assert_eq!(body, b"ok");
        Ok(())
    }

    #[test]
    fn urls_and_request_targets() {
        for (url, tls, port, path, authority) in [
            ("http://imp.test", false, 80, "/", "imp.test"),
            ("https://imp.test?q=1#local", true, 443, "/?q=1", "imp.test"),
            (
                "https://imp.test:8443/a%20b?x=1&y=2",
                true,
                8443,
                "/a%20b?x=1&y=2",
                "imp.test:8443",
            ),
            ("http://192.0.2.1:8080/", false, 8080, "/", "192.0.2.1:8080"),
        ] {
            let t = parse_url(url).unwrap();
            assert_eq!((t.tls, t.port), (tls, port));
            assert_eq!(t.request.uri(), path);
            assert_eq!(t.request.headers()[header::HOST], authority);
            assert_eq!(t.request.headers()[header::USER_AGENT], USER_AGENT);
            assert_eq!(t.request.headers()[header::CONNECTION], "close");
        }
    }

    #[tokio::test]
    async fn stdout_contains_only_body_bytes() {
        for (wire, expected) in [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na\0\xff"[..], &b"a\0\xff"[..]),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n2;ext=1\r\nhe\r\n3\r\nllo\r\n0\r\nX-End: done\r\n\r\n", b"hello"),
            (b"HTTP/1.1 204 No Content\r\n\r\n", b""),
            (b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\nmissing", b"missing"),
        ] {
            let (stream, mut peer) = io::duplex(1024);
            let serve = async {
                use tokio::io::AsyncReadExt;
                let mut request = [0; 256];
                assert!(peer.read(&mut request).await.unwrap() > 0);
                peer.write_all(wire).await.unwrap();
                peer.shutdown().await.unwrap();
            };
            let mut output = Vec::new();
            let request = parse_url("http://imp.test").unwrap().request;
            let (result, ()) = tokio::join!(get(stream, request, &mut output), serve);
            result.unwrap();
            assert_eq!(output, expected);
        }
    }

    #[test]
    fn reject_invalid_targets() {
        for url in [
            "imp.test",
            "ftp://imp.test",
            "http://user@imp.test/",
            "https://[::1]/",
            "http://imp.test:65536/",
            "http://imp.test:0/",
            "http://imp.test/\r\nX-Test: bad",
        ] {
            assert!(parse_url(url).is_err(), "{url:?}");
        }
    }
}
