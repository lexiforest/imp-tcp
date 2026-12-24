# TCP and IPv4 profiles

Each outgoing connection gets a copy of one profile. Profiles can share a
TUN interface. The tables describe the headers at the TUN and the behavior
of the userspace stack. Forwarding changes TTL, network policy can remark
DSCP, and a peer can decline negotiated options.

Of the original 28 rows, 26 are implemented. Configurable retransmission
backoff remains pending and IPv4 options are excluded. The effort column records the original
estimate for settings added in this round or still pending. Only rows with
a field name accept configuration.

## Native SYN captures

| Capture | Source | MTUs | SYN packets including retries |
| --- | --- | --- | ---: |
| [mac.json](fingerprints/mac.json) | macOS 27.0 on utun | 1500, 1280 | 8 |
| [linux.json](fingerprints/linux.json) | Native curl on Debian 12, captured at eth0 | 1500 | 2 |
| [win.json](fingerprints/win.json) | Windows Server 2022 and 2025 on Wintun | 1500, 1280 | 20 |

Each entry in `captures` groups the shared IPv4 and TCP fields for one
build and MTU. Within `samples`, each `attempt` of 0 starts a new connection.
Higher numbers record its retries. Flags are decimal and a null timestamp
means the option was absent. TTL is measured at the sending interface.
The JSON records observations. Use the proxy examples for configuration.

## Measured macOS preset

The HTTP client uses `Options::macos()` on macOS. The
[macOS proxy example](proxy.macos.example.json) applies the same settings
to its default profile. The tables below list the library defaults.

On this Apple silicon Mac running macOS 27.0 (26A428), the
[local capture test](src/imp-tcp/src/native_syn.rs) opened two temporary
utun links. It recorded three native IPv4 opens per link to local ports
80 and 443 and one retry per link. Both links showed the following.

| Field | Observation |
| --- | --- |
| IPv4 | TTL 64, DSCP 0, ECN 0, DF set, ID 0 |
| SYN window | 65535, scale 6 |
| MSS | 1460 at MTU 1500, 1240 at MTU 1280 |
| TCP options, in order | MSS, NOP, scale, NOP, NOP, timestamp, SACK permitted, EOL, zero |
| Flags | SYN + ECE + CWR initially, plain SYN on the first retry after about 1 second |
| Timestamp | Different starting values across connections, about 1000 ticks per second |

The preset keeps MSS tied to MTU and uses a fresh timestamp offset per
connection. Sequence numbers and checksums come from the stack. These
observations cover the outgoing handshake at utun. Forwarding can change
the header on the physical network. Established traffic uses smoltcp's
buffer management, ACK timing and congestion control. TLS is independent.

The offline `macos_syn_and_first_retry_match_native_utun` test checks the
same fields as the native capture. To repeat the capture, run
`cargo test --locked -p imp-tcp --lib --no-run` as a normal user. Run the
printed test binary with `sudo` and arguments
`--ignored --exact native_syn::local_syn --nocapture`. The test needs
unused local endpoint pairs 192.0.2.5–192.0.2.6 and 192.0.2.9–192.0.2.10.

## Measured Windows Server presets

The [Windows workflow](.github/workflows/windows.yml) opens a temporary
Wintun adapter on each x64 runner. Native Winsock initiates three IPv4
connections per MTU to an unresponsive virtual peer on ports 443, 80 and
443. The first attempt waits 3.8 seconds to include two retries. No
Internet endpoint or detection service is involved. Both runners reported
ECN enabled and an initial RTO of 1000 ms.

| Native capture | Rust preset | HTTP client profile | Window at MTU 1500 | Window at MTU 1280 |
| --- | --- | --- | ---: | ---: |
| [Server 2022 build 20348](tests/windows/server-2022.txt) | `Options::windows_2022()` | `windows-2022` | 64240 | 64480 |
| [Server 2025 build 26100](tests/windows/server-2025.txt) | `Options::windows_2025()` | `windows-2025` | 65535 | 65535 |

The Server 2022 preset rounds down to a whole number of MSS units. This
fits both observations, with 44 × 1460 and 52 × 1240 bytes. Other MTUs
are an extrapolation. The [Windows proxy example](proxy.windows.example.json)
uses the 2025 settings for `default` and includes a `windows-2022` profile.

| Field | Both builds at the Wintun boundary |
| --- | --- |
| IPv4 | 52 bytes total, TTL 128, DSCP 0, DF set, sequential IDs within each capture |
| TCP options | MSS, NOP, scale 8, NOP, NOP, SACK permitted. Timestamps absent |
| MSS | 1460 at MTU 1500 and 1240 at MTU 1280 |
| Initial SYN and first retry | TCP SYN + ECE + CWR (0xc2), IP ECT(0) |
| Second retry | Plain SYN (0x02), IP ECN 0 |

The [packet test](src/imp-tcp/src/windows_syn.rs) checks both presets
and their retries with a simulated clock. CI applies the same assertions
to live native packets. The captures include variable ID values for
reference. Each stack generates its own IDs, checksums and sequence numbers.
These measurements cover the outgoing IPv4 handshake on the specified
Server images. Windows desktop editions, other TCP policies, established
connections and packets after forwarding can differ.

To measure a different Windows installation, build
`cargo test --locked -p imp-tcp --no-default-features --lib --no-run`.
Place the [Wintun DLL](README.md#native-windows) beside the printed test
executable. Run it as Administrator with arguments
`--ignored --exact device::windows::tests::native_syn --nocapture`.
Leave `IMP_EXPECT_SERVER` unset to log observations without checking a
specific build. Use the same unused address pairs as the macOS test.

## IPv4

| Setting | Field | Default | Status | Effort | Values and behavior |
| --- | --- | --- | --- | --- | --- |
| Initial TTL | `hop_limit` | 64 | Implemented | — | 1–255, before host forwarding |
| DSCP | `dscp` | 0 | Implemented | Low | 0–63, the six-bit code point |
| SYN ECT(0) | `syn_ect` | false | Implemented | — | Mark active SYNs while offering ECN. Requires `ecn` |
| ECN marking | `ecn` | false | Implemented | High | ECT(0) on new data after negotiation |
| Don't Fragment | `dont_fragment` | true | Implemented | Medium | Set false to allow downstream fragmentation |
| IP ID generation | `ip_id` | `zero` | Implemented | Medium | `zero` or `sequential` |
| IPv4 options | — | None | Excluded | — | Fixed 20-byte IPv4 header |

Clearing DF requires `"ip_id": "sequential"`. The counter starts from a
randomized seed, is shared by the interface and wraps at 16 bits. At high
packet rates, IDs can repeat while fragments are still in flight. Prefer
DF and a suitable MTU. Clearing DF does not enable local reassembly or
path MTU discovery. See [RFC 6864](https://www.rfc-editor.org/rfc/rfc6864.html).

## TCP handshake

| Setting | Field | Default | Status | Effort | Values and behavior |
| --- | --- | --- | --- | --- | --- |
| Advertised MSS cap | `mss_cap` | null | Implemented | — | 48–65535 bytes, limited by MTU minus fixed IP and TCP headers |
| Initial receive window cap | `initial_window_cap` | null | Implemented | — | 1–65535 bytes, limited by available receive space on SYN |
| SACK permitted | `sack` | true | Implemented | — | Allow selective acknowledgment negotiation |
| Initial window rounding | `whole_mss_window` | false | Implemented | — | Round down after the cap when at least one advertised MSS fits |
| Window scaling | `window_scaling` | true | Implemented | — | Offer window scaling |
| Window scale factor | `window_scale` | null | Implemented | Medium | 0–14, null derives the local shift from receive capacity |
| Timestamps | `timestamps` | true | Implemented | — | Offer timestamps |
| Timestamp clock | `timestamp_tick_ms` | 1 | Implemented | Medium | Monotonic ticks of 1, 4, 10, 100 or 1000 ms |
| Timestamp offset | `randomize_timestamp` | false | Implemented | — | Add a per-connection random offset when timestamps are enabled |
| TCP option ordering | `option_order` | `[2,3,4,8]` | Implemented | Medium | SYN option kind numbers, each exactly once |
| TCP option padding | `option_padding` | `zero` | Implemented | Medium | `zero`, `nop`, `aligned` or `aligned_sack` |
| ECN negotiation | `ecn` | false | Implemented | High | Offer classic ECN on the initial SYN |
| ECN retries | `ecn_syn_retries` | 0 | Implemented | — | Keep offering ECN for 0–255 SYN retransmissions. Nonzero requires `ecn` |

The `ecn` switch controls both layers. With
[classic ECN](https://www.rfc-editor.org/rfc/rfc3168.html#section-6.1),
the peer accepts by returning ECE without CWR on its SYN-ACK.
The stack echoes CE marks with ECE until CWR arrives. When a peer
signals congestion, Reno or CUBIC reduces the window once per flight
and sends CWR on the next new data. Pure ACKs and data retransmissions
remain unmarked.

The order lists MSS (2), window scale (3), SACK permitted (4) and
timestamp (8). Disabled options are skipped. The stack adds 0–3 trailing
bytes to align the TCP header to four bytes. Zero padding uses end-of-list
followed by zeros. NOP padding uses one-byte no-op options. The `aligned` mode
inserts one NOP before window scale and two before timestamps, skipping
prefixes for omitted options and zero-filling the tail. The `aligned_sack` mode also
inserts two NOPs before SACK permitted. Established
packets retain the stack's normal option order and use the chosen padding.
See [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html).

An explicit shift requires `window_scaling: true` and at least
`2^window_scale` bytes of receive capacity. Zero offers a shift of zero.
If the peer declines scaling, both directions use unscaled windows. The
SYN window is always unscaled. After negotiation, each direction uses its
own shift. See [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323.html).

## TCP runtime

| Setting | Field | Default | Status | Effort | Values and behavior |
| --- | --- | --- | --- | --- | --- |
| Receive buffer | `recv_buffer` | 65536 | Implemented | — | 1024–16777216 bytes |
| Send buffer | `send_buffer` | 65536 | Implemented | — | 1024–16777216 bytes |
| Congestion control | `congestion` | `cubic` | Implemented | — | `cubic` or `reno` |
| Disable Nagle | `nodelay` | true | Implemented | — | Set false to enable Nagle |
| Delayed ACK | `ack_delay_ms` | 10 | Implemented | — | 0–500 ms, zero disables delay |
| Keepalive | `keepalive_ms` | 0 | Implemented | — | Interval in ms, zero disables |
| Connect timeout | `connect_timeout_ms` | 10000 | Implemented | — | Positive ms, includes proxy DNS |
| Idle timeout | `idle_timeout_ms` | 300000 | Implemented | — | Time without application reads or writes, zero disables |
| Initial congestion window | `initial_cwnd_segments` | null | Implemented | Medium | 1–10 segments, null keeps controller default |
| Initial retransmission timeout | `initial_rto_ms` | 1000 | Implemented | Medium | 1000–60000 ms before RTT measurement |
| Retransmission backoff | — | Exponential | Pending | High | Fixed doubling with a 60-second ceiling |
| Maximum retransmissions | `max_retransmissions` | null | Implemented | Medium | 0–255 consecutive retry events, null imposes no retry count limit |

The initial congestion window controls outbound data. Its byte budget
uses the smaller of the peer MSS and local MTU-derived MSS and follows
the [RFC 6928](https://www.rfc-editor.org/rfc/rfc6928.html#section-2)
upper bound. A SYN retransmission reduces a configured initial flight to
one segment. The peer's receive window can further restrict transmission.

The first transmission is free. Zero retries closes the connection on
the first retransmission opportunity. Timeout and fast retransmit events
count until an ACK advances the send sequence. Duplicate ACKs do not
reset the count. Keepalives and zero-window probes are separate. Exhaustion
returns `ETIMEDOUT`. Connect and idle deadlines still apply independently.
An RTT sample replaces the initial timer with an adaptive estimate under
[RFC 6298](https://www.rfc-editor.org/rfc/rfc6298.html).

## Computed state

| Fields | Source |
| --- | --- |
| IP version and protocol | IPv4 and TCP |
| IP header length, total length and checksum | Serialized IPv4 packet |
| IP fragment offset and MF flag | Fragmentation state |
| TCP header length | Options and padding |
| TCP checksum | Pseudo-header, TCP header and payload |
| TCP sequence and acknowledgment numbers | Connection state and received bytes |
| TCP flags and urgent pointer | TCP state machine and urgent data state |
| Timestamp value and echo | Selected clock and peer timestamp |
| Advertised receive window | Available buffer space, handshake cap and negotiated shift |

## Interfaces and infrastructure

| Component | Status |
| --- | --- |
| [Vendored smoltcp 0.14.0](vendor/README.md) | Implemented |
| Per-connection settings and concurrent profiles | Implemented |
| Rust API and default Tokio adapter | Implemented |
| [C ABI](src/imp-tcp/include/imp_tcp.h) | Implemented |
| Linux TUN | Implemented |
| [Native macOS utun](README.md#native-macos) | Implemented |
| [Windows Wintun](README.md#native-windows) | Implemented, x64 MSVC on Server 2022 and 2025 |
| SOCKS5 CONNECT and JSON profiles | Implemented |
| Direct curl-impersonate integration | Pending |

In JSON, put a profile under `profiles` and choose its name in a user
entry. See [proxy.example.json](proxy.example.json). Missing fields use
the defaults above. Optional fields also accept `null`. Unknown fields
and invalid combinations fail configuration validation before opening
the TUN. Run `IMP_PASSWORD=test cargo run --locked -- -c proxy.example.json --check`
to validate the Linux example. Use [proxy.macos.example.json](proxy.macos.example.json)
on macOS and [proxy.windows.example.json](proxy.windows.example.json) on Windows.
The optional top-level `tun_host` sets the macOS or Windows endpoint,
and `source` sets the stack endpoint. Both addresses must be distinct
and unused. Linux expects a separately configured TUN and omits `tun_host`.

Rust callers use `imptcp::Options` with `..Options::default()`. Optional
fields use `None`. The two caps use `Option<NonZeroU16>`. The stack
validates each profile before opening a connection.

C callers initialize `ImpProfile` with `imp_default_profile()` and pass
it to `imp_connect_profile`. Existing fields remain in `profile.options`
and `profile.handshake`. Use `imp_connect_macos`,
`imp_connect_windows_2022` or `imp_connect_windows_2025` for a measured preset.
The existing by-value `ImpProfile` keeps its layout and leaves ECN settings,
`whole_mss_window` and `randomize_timestamp` disabled.
Flags are 0 or 1. IP ID and padding use 0 for zero and 1 for sequential
or NOP respectively. Padding also accepts 2 for aligned and 3 for aligned_sack.
Use 0 for automatic caps and initial congestion
window, `UINT8_MAX` for automatic window shift, and `UINT16_MAX` for
unlimited retries. The original `imp_connect` and
`imp_connect_with_handshake` use defaults for all new fields.

The [development checks](README.md#development-checks) cover serialized
SYNs, validation, initial flights, timers and ACK progress. The
[isolated Linux test](README.md#run-a-local-test) exercises the C API
and concurrent SOCKS5 profiles against Linux TCP.
