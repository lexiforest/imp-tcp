# imp-tcp

An outbound IPv4 TCP client library for Linux TUN, macOS utun and Windows Wintun.
Each connection has its own TCP settings. Streams share a worker and
packet interface. The default `tokio` feature provides asynchronous I/O.
Enable `serde` to deserialize connection options.

```sh
cargo add imp-tcp
```

The Rust library name is `imptcp`. With a configured Linux TUN named
`imp0`, a connection can be opened from a Tokio runtime as follows.

```rust
use imptcp::{Options, Stack, Stream};
use std::net::SocketAddrV4;

async fn connect(peer: SocketAddrV4) -> std::io::Result<Stream> {
    let stack = Stack::open("imp0", "192.0.2.2".parse().unwrap(), 1500, 128)?;
    stack.connect(peer, Options::default()).await
}
```

The host must route traffic for the stack address. See the
[setup instructions and C API](https://github.com/lexiforest/imp-tcp#readme)
and the [HTTP and HTTPS example](https://github.com/lexiforest/imp-tcp/blob/HEAD/src/imp-tcp/examples/http_client.rs).

Licensed under MIT. The underlying `imp-smoltcp` fork uses 0BSD.
