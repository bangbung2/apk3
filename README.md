# BugScanner Pro Android

Lightweight Android network diagnostics for targets you own or are authorized to test.

## Default configuration
- CF Host / target: `d37bawnvqx75hf.cloudfront.net`
- Bridge Host (saved as configuration reference): `sg-1.stunnel.cc`
- SNI Host: `sg-1.stunnel.cc`
- TCP / HTTP port: `80`
- TLS / WebSocket port: `443`

These values are prefilled on first launch and can be changed in Pengaturan. Bridge Host is stored as a reference value; this diagnostic app does not create or route a tunnel through it.

## Diagnostic methods
- TCP: checks whether a TCP connection can be established on port 80.
- TLS/SNI: checks whether a TLS handshake succeeds on port 443 with the selected SNI.
- HTTP: sends a basic HTTP request on port 80 and reports the response class. A 200 or 302 is **not** proof of a working tunnel.
- WebSocket: checks the WebSocket upgrade on port 443; only HTTP 101 is marked `ACTIVE WS`.

## Result labels
- `ACTIVE TCP`: TCP port is reachable; it does not mean SSH/tunnel access works.
- `ACTIVE TLS`: TLS handshake succeeded; it does not mean an SSH tunnel works.
- `ACTIVE WS`: WebSocket upgrade succeeded (HTTP 101).
- `HTTP REDIRECT`: 301/302/303/307/308; normal redirect, not tunnel-active.
- `HTTP MISDIRECTED`: 421; Host/SNI routing mismatch.
- `SSLHandshakeException`: TLS negotiation failed.
- `SocketTimeoutException`: the peer did not respond before timeout.

The result screen uses green markers for active connection checks, and includes **Copy active results** and TXT export.

## Build
Push to `main` or `master` to build an APK artifact. Push a `v*` tag to create a GitHub Release.
