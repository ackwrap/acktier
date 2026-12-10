# AckTier's QUIC dependency

This is the runtime source from [Apernet quic-go `599b15a1fa26`](https://github.com/apernet/quic-go/tree/599b15a1fa26)
(`v0.60.1-0.20260618182935-599b15a1fa26`). The upstream MIT notice is in `LICENSE`.

Imports point inside the AckTier module so both `acktierd` and programs
importing AckNet compile the same QUIC implementation. Upstream tests,
examples, and tooling are omitted. The connection, packet packer, server,
and sent packet handler sources are split at declaration boundaries to
meet the repository's file-length limit.

The Windows backend uses per-message `UDP_SEND_MSG_SIZE` (GSO) and
`UDP_RECV_MAX_COALESCED_SIZE` (URO) when Winsock supports them, with pooled GSO
control headers and cached peer addresses. QUIC still selects the datagram
boundaries and schedules the batch (up to 44 full-size datagrams / 63,888 bytes
per GSO send). The receiver sees ordinary UDP datagrams. Set
`QUIC_GO_DISABLE_GSO=true` or `QUIC_GO_DISABLE_URO=true` to disable these
offloads.

AckTier also adds zero-allocation hot-path optimizations for single-stream VPN
workloads: an O(1) in-order fast path and direct frame release in `frameSorter`,
reusable stream deadline timers, inline single-frame storage on pooled sent
packets, and preserved ACK/loss info slices in `sentPacketHandler.ReceivedAck`.

The HY2 carrier uses `MaxDatagramPayloadSize` for path sizing and
`SendDatagramContext` to cancel waits on the bounded RFC 9221 send queue.
