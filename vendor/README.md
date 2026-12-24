# imp-smoltcp

The workspace publishes the fork as `imp-smoltcp`, with the Rust library
name `smoltcp` and the upstream 0BSD license. Its release version follows
the workspace. The upstream version below identifies the source archive.

The base is the [smoltcp 0.14.0 release archive](https://static.crates.io/crates/smoltcp/smoltcp-0.14.0.crate).
The SHA-256 of the unmodified archive is
`b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f`.
Upstream records commit `cbfe05f835cfc75bf781addc1c0eb2e1a0df1ea3` in
[the release metadata](smoltcp/.cargo_vcs_info.json). The
[0BSD license](smoltcp/LICENSE-0BSD.txt) is included.

## Local changes

- [src/socket/tcp.rs](smoltcp/src/socket/tcp.rs) adds per-socket
  `HandshakeOptions` and `Socket::new_with_handshake`. The existing
  constructor uses upstream defaults. The socket keeps the configured
  caps and extension switches separate from negotiated state.
- The advertised MSS cap also bounds the delayed ACK threshold.
  Window updates start after the handshake to prevent a capped window
  from triggering repeated SYN-ACKs. Tests cover active and passive opens.
- [TCP serialization](smoltcp/src/wire/tcp.rs) carries the validated
  `TcpTxPolicy` on outgoing representations. The wire module re-exports
  this type. Local literals and test fixtures initialize the new field.
  SYNs use the configured option order, and the serializer fills any
  trailing alignment bytes before checksumming. Optional NOP prefixes
  reproduce the measured window scale, timestamp and SACK-permitted layouts.
- Active opens optionally use a per-connection timestamp offset. Classic
  IPv4 ECN carries ECE, CWR and IP marks through the interface and TCP
  socket. Reno and CUBIC handle congestion feedback without requiring loss.
  Optional SYN ECT(0) marking and the number of ECN-capable retries allow
  the two Windows Server handshakes. The SYN window can also be rounded
  down to whole MSS units after applying any cap. These settings default
  to off.
- [Interface dispatch](smoltcp/src/iface/interface/mod.rs) applies DSCP,
  DF and the per-interface ID counter. The IPv4 counter is available
  when the local fragmenter is disabled.
- The TCP socket controls the window shift, initial RTO and retry budget.
  The [congestion controllers](smoltcp/src/socket/tcp/congestion.rs)
  initialize Reno and CUBIC with the requested first-flight budget.
  Run the vendored tests with both features enabled as shown in the
  [workspace checks](../README.md#development-checks).
- The fork uses the workspace lockfile. The upstream manifest and archive
  metadata stay in the checkout for reference. Cargo generates fresh
  metadata for the published package.
- The Linux TUN/TAP examples require `--features phy-tuntap_interface`.
  The upstream benchmark requires nightly Rust and `--features nightly-bench`.
  The workspace can build and test on stable Rust on both macOS and Linux.

## Updating

Compare this directory with the original archive before upgrading.
Verify the new release checksum against the crates.io index, extract
the new source and reapply the local changes. Update the exact version
in [imp-tcp](../src/imp-tcp/Cargo.toml), the workspace lockfile and this
record. Run the [development checks and Linux test](../README.md)
including the fork's unit tests.
