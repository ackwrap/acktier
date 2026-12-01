# AckTier's QUIC BBR controller

This is the BBR controller and pacer from [Hysteria core v2.9.3](https://github.com/apernet/hysteria/tree/core/v2.9.3/core).
The upstream MIT notice is in `LICENSE.md`.

AckTier uses the standard BBR profile with its vendored QUIC stack.
The BBR sender source is split at a declaration boundary. AckTier's
peer-only Hysteria 2 handshake and stream framing live in
`internal/daemon/transport`, independently of this controller.
