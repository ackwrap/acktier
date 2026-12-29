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
    case "status", "join", "importTrust", "forgetTrust", "connect", "disconnect", "rpc":
      break
    default:
      result(FlutterMethodNotImplemented)
      return
    }

    do {
      if call.method == "status" {
        result(try VpnCore.encodeJSON(try await currentStatus()))
        return
      }
      if call.method == "rpc" {
        result(try await handleRpc(call))
        return
      }
      guard !changing else { throw VpnFailure(code: "vpn_enrollment_busy") }
      changing = true
      defer { changing = false }
      if let updated = try await change(call) {
        result(try VpnCore.encodeJSON(updated))
      } else {
        result(nil)
      }
    } catch {
      let failure = error as? VpnFailure
      result(FlutterError(
        code: failure?.code ?? "vpn_operation_failed",
        message: failure?.detail ?? error.localizedDescription,
        details: nil
      ))
    }
  }

  private func handleRpc(_ call: FlutterMethodCall) async throws -> String {
    guard let payload = call.arguments as? [String: Any],
          let action = payload["action"] as? String, !action.isEmpty
    else {
      throw VpnFailure(code: "vpn_operation_failed", detail: "missing rpc action")
    }
    if ["ping", "netcheck", "dns", "roam", "setPeerTransport", "setPeerRelay", "setICMPSimulation"].contains(action) {
      guard let session = try await loadManager()?.connection as? NETunnelProviderSession,
            session.status == .connected
      else {
        throw VpnFailure(code: "daemon_unreachable")
      }
      let message = try JSONSerialization.data(withJSONObject: payload)
      guard let responseData = await sendProviderData(session, message, timeoutMs: 8000),
            var reply = (try? JSONSerialization.jsonObject(with: responseData)) as? [String: Any]
      else {
        throw VpnFailure(code: "timeout")
      }
      if let code = reply["code"] as? String, !code.isEmpty {
        throw VpnFailure(code: code, detail: reply["detail"] as? String)
      }
      if var st = reply["status"] as? [String: Any] {
        st["connected"] = (st["authorized"] as? Bool == true) && (st["connected"] as? Bool == true)
        st["running"] = true
        st["starting"] = false
        reply["status"] = st
      }
      return try VpnCore.encodeJSON(reply)
    }

    let joiningLocally = action == "trustedJoinLocal"
    if joiningLocally {
      guard !changing else { throw VpnFailure(code: "vpn_enrollment_busy") }
      changing = true
    }
    defer { if joiningLocally { changing = false } }
    if joiningLocally { try requireIdle(try await loadManager()) }

    var reply = try await profileReply(action, payload)
    if joiningLocally { reportDisconnectError = false }
    if let live = try? await currentStatus() {
      reply["status"] = live
    }
    return try VpnCore.encodeJSON(reply)
  }

  private func change(_ call: FlutterMethodCall) async throws -> [String: Any]? {
    let manager = try await loadManager()
    switch call.method {
    case "disconnect":
      reportDisconnectError = false
      manager?.connection.stopVPNTunnel()
      return nil
    case "connect":
      var status = try await profileStatus("status")
      let ready = status["ready"] as? Bool == true
      let pending = status["pending"] as? Bool == true
      guard ready, !pending else {
        throw VpnFailure(code: "vpn_enrollment_required")
      }
      try requireIdle(manager)
      try await connect(manager)
      status["starting"] = true
      return status
    case "join":
      try requireIdle(manager)
      guard let join = call.arguments as? [String: String] else {
        throw VpnFailure(code: "vpn_operation_failed")
      }
      let status = try await profileStatus("join", ["join": join])
      reportDisconnectError = false
      return status
    case "importTrust":
      try requireIdle(manager)
      guard let trust = call.arguments as? String else {
        throw VpnFailure(code: "enrollment_trust_import_failed")
      }
      return try await profileStatus("importTrust", ["trust": trust])
    default:
      try requireIdle(manager)
      return try await profileStatus("forgetTrust")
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
      try await manager.saveToPreferences()
      try await manager.loadFromPreferences()
    }
    try manager.connection.startVPNTunnel()
    reportDisconnectError = true
  }

  private func currentStatus() async throws -> [String: Any] {
    var status = try await profileStatus("status")
    guard let session = try await loadManager()?.connection as? NETunnelProviderSession else {
      return status
    }
    switch session.status {
    case .connected, .reasserting:
      if let data = await sendProviderData(session, Data("status".utf8), timeoutMs: 1500),
         let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
         var live = reply["status"] as? [String: Any]
      {
        let authorized = live["authorized"] as? Bool == true
        let attached = live["connected"] as? Bool == true
        let coreRunning = live["running"] as? Bool == true
        live["connected"] = session.status == .connected && authorized && attached
        live["running"] = coreRunning && [.connected, .reasserting].contains(session.status)
        live["starting"] = session.status == .connecting || session.status == .disconnecting
        if let trusted = status["trusted"] { live["trusted"] = trusted }
        if let prefs = status["preferences"] { live["preferences"] = prefs }
        return live
      }
      fallthrough
    case .connecting, .disconnecting:
      status["starting"] = session.status != .disconnected && session.status != .invalid
    case .disconnected:
      let pending = status["pending"] as? Bool == true
      if reportDisconnectError, !pending, #available(iOS 16.0, *) {
        let failure: NSError? = await withCheckedContinuation { continuation in
          session.fetchLastDisconnectError { error in
            continuation.resume(returning: error as NSError?)
          }
        }
        if let failure = failure, reportDisconnectError, session.status == .disconnected {
          status["errorCode"] = failure.userInfo["AckTierCode"] as? String ?? "vpn_operation_failed"
          status["errorDetail"] = failure.localizedDescription
        }
      }
    case .invalid:
      break
    @unknown default:
      break
    }
    return status
  }

  private func sendProviderData(
    _ session: NETunnelProviderSession, _ payload: Data, timeoutMs: Int
  ) async -> Data? {
    await withCheckedContinuation { (continuation: CheckedContinuation<Data?, Never>) in
      var finished = false
      let finish: (Data?) -> Void = { data in
        guard !finished else { return }
        finished = true
        continuation.resume(returning: data)
      }
      do {
        try session.sendProviderMessage(payload) { data in
          DispatchQueue.main.async { finish(data) }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .milliseconds(timeoutMs)) { finish(nil) }
      } catch {
        finish(nil)
      }
    }
  }

  private func profileReply(_ action: String, _ arguments: [String: Any] = [:]) async throws -> [String: Any] {
    try await withCheckedThrowingContinuation { continuation in
      profileQueue.async {
        continuation.resume(with: Result { try VpnCore.rawReply(action, arguments) })
      }
    }
  }

  private func profileStatus(_ action: String, _ arguments: [String: Any] = [:]) async throws -> [String: Any] {
    let reply = try await profileReply(action, arguments)
    guard let status = reply["status"] as? [String: Any] else {
      throw VpnFailure(code: "invalid_response")
    }
    return status
  }
}
