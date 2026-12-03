import Darwin
import Foundation
import NetworkExtension

// A local datagram pair preserves packet boundaries between the public
// NEPacketTunnelFlow API and the Go packet device.
final class PacketPipe {
  let generation: UInt64
  private let flow: NEPacketTunnelFlow
  private let fd: Int32
  private var coreFd: Int32
  private let source: DispatchSourceRead
  private var buffer = [UInt8](repeating: 0, count: 65_535)

  // All operations run on the provider's serial queue.
  init(generation: UInt64, flow: NEPacketTunnelFlow, queue: DispatchQueue) throws {
    var pair: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_DGRAM, 0, &pair) == 0 else {
      throw NSError(domain: NSPOSIXErrorDomain, code: Int(errno))
    }
    self.generation = generation
    self.flow = flow
    let descriptor = pair[0]
    fd = descriptor
    coreFd = pair[1]
    source = DispatchSource.makeReadSource(fileDescriptor: descriptor, queue: queue)
    source.setEventHandler { [weak self] in self?.writeToSystem() }
    source.setCancelHandler { close(descriptor) }
    source.resume()
  }

  func attach() throws {
    let descriptor = coreFd
    coreFd = -1
    defer { close(descriptor) }
    // Go duplicates the descriptor and validates the signed configuration
    // generation before accepting packets.
    _ = try VpnCore.call("attach", ["fd": descriptor, "generation": generation])
  }

  func writeToCore(_ packet: Data) {
    packet.withUnsafeBytes { bytes in
      // A full queue drops a datagram instead of blocking the provider.
      _ = send(fd, bytes.baseAddress, bytes.count, MSG_DONTWAIT)
    }
  }

  private func writeToSystem() {
    var packets: [Data] = []
    var families: [NSNumber] = []
    for _ in 0..<64 {
      let count = buffer.withUnsafeMutableBytes { bytes in
        recv(fd, bytes.baseAddress, bytes.count, MSG_DONTWAIT)
      }
      if count <= 0 { break }
      let family: Int32
      switch buffer[0] >> 4 {
      case 4: family = AF_INET
      case 6: family = AF_INET6
      default: continue
      }
      packets.append(Data(buffer.prefix(count)))
      families.append(NSNumber(value: family))
    }
    if !packets.isEmpty {
      _ = flow.writePackets(packets, withProtocols: families)
    }
  }

  deinit {
    source.cancel()
    if coreFd >= 0 { close(coreFd) }
  }
}
