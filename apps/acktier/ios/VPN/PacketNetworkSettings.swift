import NetworkExtension

private struct PacketPrefix {
  let address: String
  let length: Int

  var isIPv6: Bool { address.contains(":") }

  var ipv4Mask: String {
    let mask = UInt32.max << (32 - length)
    return [24, 16, 8, 0].map { String((mask >> $0) & 255) }.joined(separator: ".")
  }

  init(_ cidr: String) throws {
    let parts = cidr.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count == 2, !parts[0].isEmpty, let length = Int(parts[1]),
          (1...(parts[0].contains(":") ? 128 : 32)).contains(length)
    else {
      throw VpnFailure(code: "vpn_operation_failed", detail: "Invalid signed tunnel address or route")
    }
    self.address = String(parts[0])
    self.length = length
  }
}

func packetNetworkSettings(_ config: VpnInterface, mtu: Int) throws -> NEPacketTunnelNetworkSettings {
  // Peer transports have their own endpoints; the system TUN has no single
  // remote gateway. Set only the approved split routes.
  let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
  settings.mtu = NSNumber(value: mtu)
  let routes = try (config.routes ?? []).map(PacketPrefix.init)
  if let ipv4 = try config.ipv4.map(PacketPrefix.init) {
    let ipv4Settings = NEIPv4Settings(addresses: [ipv4.address], subnetMasks: [ipv4.ipv4Mask])
    ipv4Settings.includedRoutes = routes.filter { !$0.isIPv6 }.map {
      NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.ipv4Mask)
    }
    settings.ipv4Settings = ipv4Settings
  }
  if let ipv6 = try config.ipv6.map(PacketPrefix.init) {
    let ipv6Settings = NEIPv6Settings(
      addresses: [ipv6.address], networkPrefixLengths: [NSNumber(value: ipv6.length)]
    )
    ipv6Settings.includedRoutes = routes.filter(\.isIPv6).map {
      NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.length))
    }
    settings.ipv6Settings = ipv6Settings
  }
  return settings
}
