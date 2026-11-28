# AckTier's QUIC dependency

This is the runtime source from [Apernet quic-go `599b15a1fa26`](https://github.com/apernet/quic-go/tree/599b15a1fa26)
(`v0.60.1-0.20260618182935-599b15a1fa26`). The upstream MIT notice is in `LICENSE`.

Imports point inside the AckTier module so both `acktierd` and programs
importing AckNet compile the same QUIC implementation. Upstream tests,
examples, and tooling are omitted. The connection, packet packer, server,
and sent packet handler sources are split at declaration boundaries to
meet the repository's file-length limit.

The Windows backend uses per-message `UDP_SEND_MSG_SIZE` when Winsock
supports it. QUIC still selects the datagram boundaries and schedules the
batch. The receiver sees ordinary UDP datagrams. Set
`QUIC_GO_DISABLE_GSO=true` to use ordinary sends, including on Windows.
