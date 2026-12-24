# imp-proxy

A SOCKS5 CONNECT server for Linux, macOS and Windows. The listener uses Tokio.
Outbound IPv4 connections use `imp-tcp`. A JSON configuration assigns
TCP profiles to users. UDP ASSOCIATE and BIND are unsupported.

```sh
cargo install imp-proxy --locked
```

Follow the [network setup instructions](https://github.com/lexiforest/imp-tcp#readme).
Copy the example configuration for
[Linux](https://github.com/lexiforest/imp-tcp/blob/HEAD/proxy.example.json),
[macOS](https://github.com/lexiforest/imp-tcp/blob/HEAD/proxy.macos.example.json)
or [Windows](https://github.com/lexiforest/imp-tcp/blob/HEAD/proxy.windows.example.json)
to `proxy.local.json` and set `IMP_PASSWORD` in the service environment.
Validate the configuration before starting the server.

```sh
imp-proxy --config proxy.local.json --check
imp-proxy --config proxy.local.json
```

The examples listen on loopback. SOCKS5 username and password authentication
sends credentials in cleartext, so use a protected connection to the listener.

Licensed under MIT.
