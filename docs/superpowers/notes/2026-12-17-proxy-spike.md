# Proxy override spike (Phase 5, Task 1)

Question: does a temporary `State:` Proxies value make macOS apps use our loopback
proxy, and does it vanish when the process dies? Run by hand, as root.

## Build

```sh
cd /Users/siokas/Documents/Code/rust/netsec
~/.cargo/bin/cargo build --offline -p netsec-dns --example proxy_override_spike
```

## Run A: own service key (`State:/Network/Service/netsec/Proxies`)

```sh
sudo ./target/debug/examples/proxy_override_spike --target own
```

In a second terminal:

- a) `scutil --proxy` shows HTTPS 127.0.0.1:39443 (HTTPEnable/HTTPSEnable 1).
- b) Run `nscurl https://example.com`, or open https://example.com in Safari. Do not use `curl`: it ignores the macOS system proxy. The spike prints `CONNECT example.com:443 HTTP/1.1`.
- c) `sudo kill -9 $(pgrep proxy_override_spike)`, then within 2 s `scutil --proxy` no longer shows 127.0.0.1:39443.

There is no check for Live Flows here, because no daemon runs yet. The app label check is in the README after install.

Check c uses `kill -9`, so it tests the session-teardown path (the process never runs Drop). Ctrl-C tests the clean path (Drop removes the value; the spike prints "override removed"): after Ctrl-C, `scutil --proxy` should also no longer show 127.0.0.1:39443. Run both ways if you can; end each run before starting the next.

## Run B: primary service key (`State:/Network/Service/<primary id>/Proxies`)

Only needed if Run A's check (b) failed. It refuses to run if that service already has a Proxies value.

```sh
sudo ./target/debug/examples/proxy_override_spike --target primary
```

Repeat checks a, b, c.

## Results

(to be filled in)
