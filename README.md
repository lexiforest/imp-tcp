# imp-tcp and imp-proxy

`imp-tcp` is a userspace TCP client library built on smoltcp 0.14.0.
It creates outbound IPv4 connections over Linux TUN, macOS utun or Windows Wintun. Rust
applications import `imptcp`. C applications link `libimptcp` directly.

`imp-proxy` uses the OS TCP stack for the listener, fast-socks5 for negotiation
and authentication, and imp-tcp for every outbound connection. It supports
SOCKS5 CONNECT to IPv4 addresses and hostnames. DNS uses the host resolver.
BIND, UDP ASSOCIATE, HTTP/3 and IPv6 destinations are outside this TCP path.

## Workspace

All three packages share the root `Cargo.lock` and target directory.
The default members are `imp-tcp` and `imp-proxy`. Use `--workspace` to
include the fork's own targets and tests.

| Package | Purpose | License |
| --- | --- | --- |
| [imp-tcp](src/imp-tcp) | Rust library, C header and CMake build | [MIT](LICENSE) |
| [imp-proxy](src/imp-proxy) | SOCKS5 server | [MIT](LICENSE) |
| [imp-smoltcp](vendor/README.md) | Fork of smoltcp 0.14.0 with per-socket settings | [0BSD](vendor/smoltcp/LICENSE-0BSD.txt) |

## Build

Use Rust 1.94 or newer on Linux, macOS or Windows. Build from the workspace root.

```sh
cargo build --release --locked -p imp-tcp --no-default-features
cargo build --release --locked -p imp-proxy
```

Tokio is enabled by default in `imp-tcp`. The first command opts out for
the standalone C libraries in `target/release` (`.a` and `.so` on Linux,
`.a` and `.dylib` on macOS, `imptcp.lib`, `imptcp.dll` and `imptcp.dll.lib`
on Windows MSVC). The proxy
uses the default Tokio adapter and adds JSON profile support.

## Native Windows

Windows x64 uses [Wintun](https://www.wintun.net/) for layer-3 I/O.
The [Windows workflow](.github/workflows/windows.yml) builds with MSVC on
Windows Server 2022 and 2025. Install Rust with the x64 MSVC toolchain
and the Visual Studio C++ build tools. Build as a normal user.

```powershell
cargo build --locked --release -p imp-proxy
cargo build --locked --release -p imp-tcp --example http_client
```

Download [Wintun 0.14.1](https://www.wintun.net/builds/wintun-0.14.1.zip)
and verify the ZIP against the SHA-256 on the Wintun site. For this release
the hash is `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.
Place `wintun/bin/amd64/wintun.dll` beside each executable that opens a stack.
For the commands above those directories are `target/release` and
`target/release/examples`. For a C application use the directory of the host
EXE. The loader searches only there and System32. The DLL is distributed
separately. Protect the application directory from untrusted writes.

Run the program as Administrator to create the adapter. For the proxy, set
`IMP_PASSWORD` in the service environment and use the
[Windows configuration](proxy.windows.example.json). Validation alone
needs neither elevation nor a driver.

```powershell
.\target\release\imp-proxy.exe -c proxy.windows.example.json --check
.\target\release\imp-proxy.exe -c proxy.windows.example.json
```

Each stack creates a dedicated adapter, assigns the Windows host address
and MTU, and installs one on-link /32 route to the userspace address.
Closing the last stack and stream releases the adapter. Use a unique
adapter name and two unused unicast addresses per stack. The HTTP example
uses `IMP_TUN=imp0`, `IMP_TUN_HOST=192.0.2.1`, `IMP_SOURCE=192.0.2.2` and
`IMP_MTU=1500` by default. Stop the example proxy before reusing these
values. Keep the source address off Windows interfaces.

### Routing on Windows

The adapter alone provides a local link. A native service bound to the
Windows endpoint can accept connections from the virtual peer if the
firewall permits them. CI tests this path with local HTTP, C and SOCKS5
round trips. The library leaves forwarding, firewall and NAT policy to
the administrator.

For off-host destinations, use a dedicated subnet and configure IPv4
[forwarding](https://learn.microsoft.com/en-us/powershell/module/nettcpip/set-netipinterface)
on the relevant interfaces, including the new adapter. Permit the desired
traffic through the firewall. Arrange a route back to the stack address or
source NAT at the gateway. If considering
[WinNAT](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/setup-nat-network),
check existing NAT networks first. Windows supports one NAT network per
host and containers may already depend on it. The CI jobs don't test
Internet forwarding or alter existing NAT networks.

With routing in place, select a [measured preset](CONFIG.md#measured-windows-server-presets)
and pass the URL as one argument.

```powershell
$env:IMP_TCP_PROFILE = 'windows-2022'
.\target\release\examples\http_client.exe 'https://example.com/'
```

## Native macOS

Build as your normal user. The [utun backend](src/imp-tcp/src/device/macos.rs)
needs administrator privileges to create and configure a point-to-point
interface. The [local smoke test](tests/macos.py) runs a temporary HTTP
server and invokes only the compiled client with sudo. It checks the
source address, request, response and interface cleanup.

```sh
cargo build --locked --release -p imp-tcp --example http_client
sudo -v
python3 tests/macos.py
```

The default `IMP_TUN=utun` requests a free unit. An explicit name such
as `utun20` requests that unit and fails if it is in use. Each stack
owns a new interface until the last stack and stream handles close.
The HTTP example and proxy report the assigned name on stderr. Rust
callers can use `Stack::interface_name()`.

| Client environment | Proxy JSON | Default | Purpose |
| --- | --- | --- | --- |
| `IMP_TUN` | `tun` | `utun` | Kernel-selected unit |
| `IMP_TUN_HOST` | `tun_host` | `192.0.2.1` | macOS end of the tunnel |
| `IMP_SOURCE` | `source` | `192.0.2.2` | smoltcp end of the tunnel |
| `IMP_MTU` | `mtu` | `1500` | IP packet size excluding the four-byte utun prefix |

Use unused addresses. The backend calls `/sbin/ifconfig` only on the
new interface. The point-to-point configuration adds a host route for
the stack address. It leaves the default route, IP forwarding and PF
rules unchanged. The sample addresses are for local testing and require
source NAT to access the public internet.

### Internet access on macOS

With the default stack address, use the [network helper](scripts/macos-network.sh)
once per boot. It enables **system-wide IPv4 forwarding** and acquires a
PF enable reference. Its NAT rules apply only to IPv4 TCP from
`192.0.2.2` on the default interface and the interface macOS routes
`example.com` through. It leaves the existing routes and filter rules in
place. Forwarding can affect traffic outside the stack, so turn it off
when finished on networks where this Mac should not act as a router.

```sh
sudo ./scripts/macos-network.sh up
sudo ./scripts/macos-network.sh status
sudo ./target/release/examples/http_client 'https://example.com/'
```

Run `sudo ./scripts/macos-network.sh down` to remove the helper's NAT
rules, release its PF reference and restore forwarding if the helper
enabled it. After changing VPNs or network interfaces, run `down` then
`up` to refresh the interface selection. No boot service is installed.
The helper uses the existing macOS NAT anchor and does not reload
`/etc/pf.conf`. A different stack address requires matching NAT or
a routed return path.

### SOCKS5 on macOS

For SOCKS5, set `IMP_PASSWORD` in your environment and use the loopback
[macOS example](proxy.macos.example.json). Build the proxy as above.

```sh
target/release/imp-proxy -c proxy.macos.example.json --check
sudo --preserve-env=IMP_PASSWORD ./target/release/imp-proxy -c proxy.macos.example.json
```

The network helper leaves SOCKS5 destination restrictions intact.
Some VPN resolvers return synthetic addresses in the benchmark block
`198.18.0.0/15`, which the proxy denies by default. The direct HTTP
example is independent of the proxy.

The proxy runs with the launching user's privileges for its lifetime.
Reserve this setup for local development. Use separate endpoint pairs
for simultaneous stacks. The C function `imp_stack_open` accepts
`"utun"` and uses the default host endpoint. Rust callers can override
the host endpoint with `Stack::open_with_host`.

## Minimal HTTP and HTTPS client

[examples/http_client.rs](src/imp-tcp/examples/http_client.rs) sends a single HTTP/1.1
GET through `imptcp::Stack`. On macOS it uses the
[measured macOS handshake](CONFIG.md#measured-macos-preset) automatically.
On Windows it defaults to the Server 2025 preset regardless of the local
Windows edition. On Linux it uses `Options::default()`. To override the
choice on any platform, set `IMP_TCP_PROFILE` to `default`, `macos`,
`windows-2022` or `windows-2025`.
For example, `sudo IMP_TCP_PROFILE=default ./target/release/examples/http_client 'https://example.com/'`
selects the library defaults on macOS.

The client sends an `imp-tcp/<version>` User-Agent with the build platform.
The selected TCP profile does not change that header.
The client resolves the first
IPv4 address with the host resolver. Only response body bytes go to stdout.
The HTTP status, headers, trailers and diagnostics go to stderr. Pass
one complete URL. The default port is 80 for HTTP and 443
for HTTPS. Quote URLs containing shell characters such as `&`.

On Linux with a TUN configured for external routing, try

```sh
cargo run --locked -p imp-tcp --example http_client -- 'https://example.com/?a=1&b=2' > page.html
```

HTTPS wraps the same stream in TLS with certificate and hostname verification.
The example uses the bundled WebPKI roots by default. Set `SSL_CERT_FILE`
to a PEM CA bundle to replace them for a private server. The client
removes HTTP chunk framing and streams the body without adding a newline.
It does not follow redirects or decompress content encodings.

To check what an external server receives, ProxyDetect's
[passive JSON endpoint](https://proxydetect.live/integration.html) accepts
a single GET without a browser session. It receives your public IP and
connection metadata. On macOS with forwarding configured, run

```sh
sudo ./target/release/examples/http_client 'https://engine.proxydetect.live/nojs?json=1' |
  jq '.tests.tcpip_fp.info | {error, tcpIpHighestOs, userAgentOs, fp}'
```

Compare the raw `fp` fields against the [local SYN](CONFIG.md#measured-macos-preset).
If an intermediary terminates TCP, the server sees the intermediary's SYN.
The overall proxy verdict also considers other signals.

After [configuring the Linux TUN](#provision-a-server), leave it free for the
client. Start a local HTTP server in one terminal and run the example in
another from the workspace root.

```sh
python3 -m http.server 8080 --bind 192.0.2.1 --directory src/imp-tcp/examples
```

```sh
cargo run --locked -p imp-tcp --example http_client -- http://192.0.2.1:8080/http_client.rs
```

Override the Linux defaults `IMP_TUN=imp0`, `IMP_SOURCE=192.0.2.2` and `IMP_MTU=1500`
to match your interface.

## Run a local test

The Docker test runs entirely in a new network namespace with no external
network. It creates its own TUN, runs the Rust example over HTTP and HTTPS,
checks rejection of untrusted and mismatched certificates, runs both C
clients, and exercises the proxy with simultaneous users.

```sh
docker build -f tests/Dockerfile -t imp-tcp-test .
docker run --rm --network none --cap-add NET_ADMIN --device /dev/net/tun imp-tcp-test
```

For a longer local run, add `-e IMP_SESSIONS=256 -e IMP_WORKERS=32` before
the image name. The test reports aggregate application bytes across both
directions, SOCKS CONNECT latency after authentication, and peak resident
memory. It includes the client and echo server in the elapsed time. It does
not measure internet throughput. Run `tests/linux.sh` only in the disposable
container as it assumes ownership of the test interface and appends a local
fixture to /etc/hosts.

## Provision a server

On Linux the administrator owns routing and firewall decisions. Give each stack a
dedicated persistent TUN and an unused source address. For a local test on
an unused 192.0.2.0/30 subnet, run the following as the service user with
sudo access:

```sh
sudo ip tuntap add dev imp0 mode tun user "$(id -un)"
sudo ip addr add 192.0.2.1/30 dev imp0
sudo ip link set imp0 mtu 1500 up
```

Linux owns 192.0.2.1. The library owns 192.0.2.2. Leave the latter off
Linux interfaces so replies are routed into imp0. These are documentation
addresses. For external destinations use an allocated subnet, enable
forwarding in the service namespace and provide a return route or an
approved source NAT policy. Restrict forwarding to the intended source,
destinations and established replies. The application never changes
forwarding, routes or firewall rules. The TUN MTU must match the configured
MTU and fit the outbound path.

Copy [proxy.example.json](proxy.example.json) to `proxy.local.json`. Provide
the example user's password through the service environment as `IMP_PASSWORD`.
Then validate and start the service without root:

```sh
target/release/imp-proxy --config proxy.local.json --check
target/release/imp-proxy --config proxy.local.json
```

The check validates configuration and credential variables without opening
the device. Each user selects one named profile. An empty users map allows
anonymous clients only on loopback, using the profile named `default` or
built-in defaults. An authenticated listener requires username/password
and never falls back to anonymous access. SOCKS5 credentials are sent in
cleartext. Use a protected network for the client connection.

Hostnames use the first IPv4 result. The proxy checks that exact address
before connecting. Private, loopback, link-local, shared carrier and
benchmark ranges are denied by default. `allow_internal` is an optional
array of individual IPv4 exceptions. Port zero, 0/8, multicast and
reserved high addresses are always rejected. Enforce site-specific network
boundaries at the firewall too.

## TCP policies

Each SOCKS5 CONNECT opens a new TCP connection with its own profile.
Concurrent profiles share the TUN. [CONFIG.md](CONFIG.md) lists the IPv4,
handshake and runtime settings, their defaults, allowed combinations and
implementation status.

Both caps are optional. With an IPv4 MTU of 1500, a cap of 1200 lowers
the advertised MSS from 1460 to 1200. A cap of 2000 leaves it at 1460.
The peer's MSS and the local MTU constrain outbound data segments.
The initial window cannot exceed the receive buffer. After the handshake,
available buffer space and negotiated scaling determine the window.
Disabling scaling limits the advertised window to 65535 bytes.

There is one worker per stack. It blocks in poll between packet arrivals,
application notifications and TCP deadlines. Each stream allocates both
buffers up front. The `max_connections` limit (1–32768) counts sockets still
closing, including TIME_WAIT. Allow headroom for churn. Each live socket
has a unique local port. smoltcp looks up packets by scanning its socket
set, so test the expected concurrency before deployment.

## Embed the library

Rust callers create a `Stack` once and await `stack.connect(destination,
options)`. By default a stream implements Tokio's `AsyncRead` and
`AsyncWrite`. The core also exposes nonblocking `start_connect`,
`poll_connected`, `poll_send`, `poll_recv` and `shutdown_write`.

C applications can build with CMake or link the Cargo artifacts above.

```sh
cmake -S src/imp-tcp -B target/imp-tcp-cmake
cmake --build target/imp-tcp-cmake
cmake --install target/imp-tcp-cmake --prefix "$PWD/target/install"
```

For a source build use `add_subdirectory(path/to/src/imp-tcp imp-tcp-build)`
and link `ImpTcp::static` or `ImpTcp::shared`. See the
[header](src/imp-tcp/include/imp_tcp.h) and [C example](tests/client.c).
For the measured presets use `imp_connect_macos`, `imp_connect_windows_2022`
or `imp_connect_windows_2025`. Use
`imp_default_profile()` and `imp_connect_profile` for the
[customizable C profile](CONFIG.md#interfaces-and-infrastructure).
The original `imp_connect` uses the default handshake. To customize it,
initialize `ImpHandshakeOptions` with `imp_default_handshake_options()`,
set the desired fields and call `imp_connect_with_handshake`. C uses zero
for automatic caps. Rust uses `None` and JSON uses `null` or omitted fields.

Each stream has a borrowed notification handle. After `-EAGAIN`, wait
for readability on `imp_notify_fd` with `poll` on Unix or
[`imp_notify_socket` with `WSAPoll`](tests/windows/roundtrip.c) on Windows.
Use `POLLRDNORM` on Windows and retain the full `SOCKET` width.
Call `imp_drain` and retry every pending operation. The notification
handle never carries application data. Use `imp_send` and `imp_recv` for bytes. Serialize calls per stream.
Keep the stack alive while draining pending sends. For a graceful close,
half-close the write side and read the peer's remaining data until EOF.

A future libcurl connection filter must translate send and receive interest
to this readable notification, preserve connection policy in its pool key,
and leave QUIC on its separate UDP path. The sibling curl checkout is
unchanged.

## Development checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p imp-tcp --example http_client
cargo test -p imp-tcp --locked --no-default-features
cargo test --locked -p imp-smoltcp --lib --features socket-tcp-cubic,socket-tcp-reno
cargo install cbindgen --version 0.29.4 --locked --root target/tools
target/tools/bin/cbindgen --config src/imp-tcp/cbindgen.toml --crate imp-tcp --output src/imp-tcp/include/imp_tcp.h --verify
```

Remove `--verify` to regenerate the header after intentional ABI changes.
The unit tests use local datagram pairs for packet inspection and require
no privileged network configuration.

## Publishing

Set the shared release version in `[workspace.package]` in the root
`Cargo.toml`. Update the `imp-smoltcp` requirement in `src/imp-tcp/Cargo.toml`
and the `imp-tcp` requirement in `src/imp-proxy/Cargo.toml` to match.
Run `cargo check --workspace` to refresh the lockfile, then run the
development checks above and commit the release changes.

```sh
cargo package --workspace --locked --list
cargo publish --workspace --locked --dry-run
```

After checking the package contents, authenticate with `cargo login` and
run `cargo publish --workspace --locked` to upload the fork, library and
server in dependency order.
