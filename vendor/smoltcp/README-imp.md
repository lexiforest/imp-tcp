# imp-smoltcp

This is the [imp-tcp](https://github.com/lexiforest/imp-tcp) project's
fork of [smoltcp 0.14.0](https://github.com/smoltcp-rs/smoltcp).
The fork has its own version numbers and retains the Rust library name
`smoltcp` and the upstream 0BSD license.

The fork adds per-socket TCP handshake options, IPv4 transmission policies,
ECN support and controls for retransmissions and the initial congestion window.
See the [fork notes](https://github.com/lexiforest/imp-tcp/blob/HEAD/vendor/README.md)
for provenance and changes. Applications using the higher-level TCP client
can depend on `imp-tcp` directly.
