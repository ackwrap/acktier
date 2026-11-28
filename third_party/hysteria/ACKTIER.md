# AckTier's Hysteria dependency

This is the runtime source from [Hysteria core v2.9.3](https://github.com/apernet/hysteria/tree/core/v2.9.3/core).
The upstream MIT notice is in `LICENSE.md`.

Imports point inside the AckTier module, including the dependency on
`third_party/quic-go`, so programs importing AckNet use the same HY2
implementation as the daemon. The BBR sender source is split at a
declaration boundary. The Hysteria wire protocol and behavior are unchanged.
