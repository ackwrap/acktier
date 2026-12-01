package protocol

// RelayBindAckSignalingOnly is the success message for a center that forwards
// only signaling. The existing success flag also lets older clients bind.
const RelayBindAckSignalingOnly = "signaling-only"

// IsRelaySignalingPacket recognizes bounded peer signaling on a center relay.
// The recipient still verifies the end-to-end authentication.
func IsRelaySignalingPacket(pkt []byte) bool {
	const maxSignalingSize = 4 << 10 // Fits the largest encoded PunchCoord.
	if len(pkt) > maxSignalingSize {
		return false
	}
	pType, flags, _, err := ParseHeader(pkt)
	if err != nil {
		return false
	}
	switch pType {
	case PacketHandshakeInit, PacketHandshakeAck:
		// Handshakes carry a short sealed proof, not an arbitrary payload.
		return flags == 0 && len(pkt) >= HandshakeMinSize+ControlAuthTagSize && len(pkt) <= HandshakeMinSize+64
	case PacketPing, PacketPong:
		if flags != FlagControlAuth {
			return false
		}
		_, _, _, _, _, err := DecodeProbePacket(pkt)
		return err == nil
	case PacketPunchCoord:
		return flags&^FlagPunchReply == FlagControlAuth && len(pkt) >= punchCoordHeaderSize+ControlAuthTagSize
	default:
		return false
	}
}
