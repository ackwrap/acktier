import Foundation
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider {
  private let queue = DispatchQueue(label: "com.ackwrap.acktier.packet-tunnel")
  private let diagnosticsQueue = DispatchQueue(label: "com.ackwrap.acktier.diagnostics", qos: .userInitiated)
  private var startCompletion: ((Error?) -> Void)?
  private var monitor: DispatchSourceTimer?
  private var startDeadline: DispatchTime?
  private var pipe: PacketPipe?
  private var active = false
  private var settingsInstalled = false
  private var applyingSettings = false
  private var readingPackets = false
  private var epoch = 0

  override func startTunnel(
    options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void
  ) {
    queue.async {
      guard !self.active else {
        completionHandler(VpnFailure(code: "vpn_enrollment_busy"))
        return
      }
      self.active = true
      self.startCompletion = completionHandler
      do {
        let status = try VpnCore.call("start")
        self.startDeadline = .now() + .seconds(25)
        try self.reconcile(status)
        let monitor = DispatchSource.makeTimerSource(queue: self.queue)
        monitor.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(200))
        monitor.setEventHandler { [weak self] in self?.refresh() }
        self.monitor = monitor
        monitor.resume()
      } catch {
        self.fail(error)
      }
    }
  }

  override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    queue.async {
      let start = self.startCompletion
      self.shutdown()
      start?(VpnFailure(code: "vpn_operation_failed", detail: "The VPN was stopped"))
      completionHandler()
    }
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    guard let completion = completionHandler else { return }
    if messageData == Data("status".utf8) {
      queue.async {
        let reply = try? VpnCore.rawReply("status")
        completion(reply.flatMap { try? JSONSerialization.data(withJSONObject: $0) })
      }
      return
    }
    guard let payload = (try? JSONSerialization.jsonObject(with: messageData)) as? [String: Any],
          let action = payload["action"] as? String,
          ["ping", "netcheck", "dns", "roam", "setPeerTransport", "setPeerRelay", "setICMPSimulation"].contains(action)
    else {
      completion(nil)
      return
    }
    diagnosticsQueue.async {
      do {
        let reply = try VpnCore.rawReply(action, payload)
        completion(try? JSONSerialization.data(withJSONObject: reply))
      } catch let failure as VpnFailure {
        let errObj: [String: Any] = ["code": failure.code, "detail": failure.detail ?? ""]
        completion(try? JSONSerialization.data(withJSONObject: errObj))
      } catch {
        let errObj: [String: Any] = ["code": "vpn_operation_failed", "detail": error.localizedDescription]
        completion(try? JSONSerialization.data(withJSONObject: errObj))
      }
    }
  }

  private func refresh() {
    guard active else { return }
    if let deadline = startDeadline, DispatchTime.now() >= deadline {
      fail(VpnFailure(code: "vpn_start_timeout"))
      return
    }
    guard !applyingSettings else { return }
    do {
      try reconcile(VpnCore.call("status"))
    } catch {
      fail(error)
    }
  }

  private func reconcile(_ status: VpnStatus) throws {
    if status.pending && !status.authorized {
      throw VpnFailure(code: "daemon_enrollment_pending")
    }
    guard status.authorized, let config = status.interface, let mtu = status.mtu else {
      clearRoutes()
      return
    }
    if status.connected && pipe?.generation == config.generation { return }

    let settings = try packetNetworkSettings(config, mtu: mtu)
    pipe = nil
    if startCompletion == nil { reasserting = true }
    applyingSettings = true
    let session = epoch
    setTunnelNetworkSettings(settings) { [weak self] error in
      guard let self = self else { return }
      self.queue.async {
        guard self.active, self.epoch == session else { return }
        self.applyingSettings = false
        if let error = error {
          self.fail(error)
          return
        }
        self.settingsInstalled = true
        do {
          let pipe = try PacketPipe(generation: config.generation, flow: self.packetFlow, queue: self.queue)
          try pipe.attach()
          self.pipe = pipe
          self.reasserting = false
          let start = self.startCompletion
          self.startCompletion = nil
          self.startDeadline = nil
          start?(nil)
          self.readFromSystem()
        } catch let error as VpnFailure where error.code == "vpn_routes_changed" {
          // The signed map changed while iOS applied the settings. Clear the
          // stale routes before the next refresh tries the current map.
          self.clearRoutes()
        } catch {
          self.fail(error)
        }
      }
    }
  }

  private func clearRoutes() {
    pipe = nil
    if startCompletion == nil { reasserting = true }
    guard settingsInstalled else { return }
    applyingSettings = true
    let session = epoch
    setTunnelNetworkSettings(nil) { [weak self] error in
      guard let self = self else { return }
      self.queue.async {
        guard self.active, self.epoch == session else { return }
        self.applyingSettings = false
        self.settingsInstalled = false
        if let error = error { self.fail(error) }
      }
    }
  }

  private func readFromSystem() {
    guard active, let pipe = pipe, !readingPackets else { return }
    readingPackets = true
    let session = epoch
    packetFlow.readPackets { [weak self, weak pipe] packets, _ in
      guard let self = self else { return }
      self.queue.async {
        guard self.active, self.epoch == session else { return }
        self.readingPackets = false
        if let pipe = pipe, self.pipe === pipe {
          for packet in packets { pipe.writeToCore(packet) }
        }
        self.readFromSystem()
      }
    }
  }

  private func fail(_ error: Error) {
    let start = startCompletion
    shutdown()
    if let start = start {
      start(error)
    } else {
      cancelTunnelWithError(error)
    }
  }

  private func shutdown() {
    epoch += 1
    active = false
    readingPackets = false
    applyingSettings = false
    settingsInstalled = false
    startCompletion = nil
    startDeadline = nil
    reasserting = false
    monitor?.cancel()
    monitor = nil
    pipe = nil
    _ = try? VpnCore.call("stop")
  }
}
