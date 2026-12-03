import Flutter
import NetworkExtension

@MainActor
final class VpnChannel {
  private let profileQueue = DispatchQueue(label: "com.ackwrap.acktier.vpn-profile", qos: .userInitiated)
  private var changing = false
  private var reportDisconnectError = false

  func register(_ messenger: FlutterBinaryMessenger) {
    let channel = FlutterMethodChannel(name: "com.ackwrap.acktier/vpn", binaryMessenger: messenger)
    channel.setMethodCallHandler { [weak self] call, result in
      Task { @MainActor in
        guard let self = self else {
          result(FlutterMethodNotImplemented)
          return
        }
        await self.handle(call, result: result)
      }
    }
  }

  private func handle(_ call: FlutterMethodCall, result: FlutterResult) async {
    switch call.method {
    case "status", "join", "importTrust", "forgetTrust", "connect", "disconnect":
      break
    default:
      result(FlutterMethodNotImplemented)
      return
    }

    do {
      if call.method == "status" {
        result(try await currentStatus().json())
        return
      }
      guard !changing else { throw VpnFailure(code: "vpn_enrollment_busy") }
      changing = true
      defer { changing = false }
      result(try await change(call)?.json())
    } catch {
      let failure = error as? VpnFailure
      result(FlutterError(
        code: failure?.code ?? "vpn_operation_failed",
        message: failure?.detail ?? error.localizedDescription,
        details: nil
      ))
    }
  }

  private func change(_ call: FlutterMethodCall) async throws -> VpnStatus? {
    let manager = try await loadManager()
    switch call.method {
    case "disconnect":
      reportDisconnectError = false
      manager?.connection.stopVPNTunnel()
      return nil
    case "connect":
      var status = try await profile("status")
      guard status.ready, !status.pending else {
        throw VpnFailure(code: "vpn_enrollment_required")
      }
      try requireIdle(manager)
      try await connect(manager)
      status.starting = true
      return status
    case "join":
      try requireIdle(manager)
      guard let join = call.arguments as? [String: String] else {
        throw VpnFailure(code: "vpn_operation_failed")
      }
      let status = try await profile("join", ["join": join])
      reportDisconnectError = false
      return status
    case "importTrust":
      try requireIdle(manager)
      guard let trust = call.arguments as? String else {
        throw VpnFailure(code: "enrollment_trust_import_failed")
      }
      return try await profile("importTrust", ["trust": trust])
    default:
      try requireIdle(manager)
      return try await profile("forgetTrust")
    }
  }

  private func providerID() throws -> String {
    guard let id = Bundle.main.bundleIdentifier else {
      throw VpnFailure(code: "vpn_core_unavailable")
    }
    return id + ".PacketTunnel"
  }

  private func loadManager() async throws -> NETunnelProviderManager? {
    let id = try providerID()
    return try await NETunnelProviderManager.loadAllFromPreferences().first {
      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == id
    }
  }

  private func requireIdle(_ manager: NETunnelProviderManager?) throws {
    if let connection = manager?.connection,
       connection.status != .disconnected && connection.status != .invalid {
      throw VpnFailure(code: "vpn_enrollment_busy")
    }
  }

  private func connect(_ saved: NETunnelProviderManager?) async throws {
    let manager = saved ?? NETunnelProviderManager()
    if saved == nil || !manager.isEnabled {
      let configuration = NETunnelProviderProtocol()
      configuration.providerBundleIdentifier = try providerID()
      configuration.serverAddress = "AckTier"
      manager.protocolConfiguration = configuration
      manager.localizedDescription = "AckTier"
      manager.isEnabled = true
      // iOS requests consent when the app first saves this configuration.
      try await manager.saveToPreferences()
      try await manager.loadFromPreferences()
    }
    try manager.connection.startVPNTunnel()
    reportDisconnectError = true
  }

  private func currentStatus() async throws -> VpnStatus {
    var status = try await profile("status")
    guard let session = try await loadManager()?.connection as? NETunnelProviderSession else {
      return status
    }
    switch session.status {
    case .connected, .reasserting:
      if var live = await providerStatus(session) {
        live.connected = session.status == .connected && live.authorized && live.connected
        live.running = live.running && [.connected, .reasserting].contains(session.status)
        live.starting = session.status == .connecting || session.status == .disconnecting
        return live
      }
      fallthrough
    case .connecting, .disconnecting:
      status.starting = session.status != .disconnected && session.status != .invalid
    case .disconnected:
      if reportDisconnectError, !status.pending, #available(iOS 16.0, *) {
        let failure: NSError? = await withCheckedContinuation { continuation in
          session.fetchLastDisconnectError { error in
            continuation.resume(returning: error as NSError?)
          }
        }
        if let failure = failure, reportDisconnectError, session.status == .disconnected {
          status.errorCode = failure.userInfo["AckTierCode"] as? String ?? "vpn_operation_failed"
          status.errorDetail = failure.localizedDescription
        }
      }
    case .invalid:
      break
    @unknown default:
      break
    }
    return status
  }

  private func providerStatus(_ session: NETunnelProviderSession) async -> VpnStatus? {
    await withCheckedContinuation { (continuation: CheckedContinuation<VpnStatus?, Never>) in
      var finished = false
      let finish: (Data?) -> Void = { data in
        guard !finished else { return }
        finished = true
        continuation.resume(returning: data.flatMap { try? JSONDecoder().decode(VpnStatus.self, from: $0) })
      }
      do {
        try session.sendProviderMessage(Data("status".utf8)) { data in
          DispatchQueue.main.async { finish(data) }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(1500)) { finish(nil) }
      } catch {
        finish(nil)
      }
    }
  }

  private func profile(_ action: String, _ arguments: [String: Any] = [:]) async throws -> VpnStatus {
    try await withCheckedThrowingContinuation { continuation in
      profileQueue.async {
        continuation.resume(with: Result { try VpnCore.call(action, arguments) })
      }
    }
  }
}
