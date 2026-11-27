# AckTier's AnyTLS dependency

This directory contains [sing-anytls v0.0.13](https://github.com/anytls/sing-anytls/tree/v0.0.13)
(`479cb5bd490a2f4b1b6e8cd82b821afb392a94c8`). The local change in
`session/stream.go` synchronizes publication of the stream's close error:
the session receive loop can close a stream while AckTier is writing to it.
The AnyTLS framing, authentication, and padding are upstream code.

Imports are adjusted to build the patched source as part of the AckTier Go
module. After an upstream release fixes the race, the driver can import that
release and this copy can be removed.

The upstream copyright and GPL-3.0-or-later notice are in `LICENSE`;
`COPYING` contains the GPLv3 license text.
