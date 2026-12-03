import Darwin
import Foundation

struct VpnFailure: LocalizedError, CustomNSError {
  let code: String
  var detail: String? = nil

  var errorDescription: String? { detail ?? code }
  static var errorDomain: String { "com.ackwrap.acktier.vpn" }
  var errorCode: Int { 1 }
  var errorUserInfo: [String: Any] {
    [NSLocalizedDescriptionKey: detail ?? code, "AckTierCode": code]
  }
}

struct VpnInterface: Codable {
  let generation: UInt64
  let ipv4: String?
  let ipv6: String?
  let routes: [String]?
}

struct VpnStatus: Codable {
  let ready: Bool
  let pending: Bool
  let serverUrl: String?
  let trustImported: Bool
  var running: Bool
  let authorized: Bool
  var connected: Bool
  let interface: VpnInterface?
  let mtu: Int?
  var starting: Bool?
  var errorCode: String?
  var errorDetail: String?

  func json() throws -> String {
    String(decoding: try JSONEncoder().encode(self), as: UTF8.self)
  }
}

enum VpnCore {
  private struct Reply: Decodable {
    let status: VpnStatus?
    let code: String?
    let detail: String?
  }

  private static let directory = Result<URL, Error> {
    let files = FileManager.default
    guard let group = Bundle.main.object(forInfoDictionaryKey: "AckTierVPNAppGroup") as? String,
          !group.isEmpty,
          let container = files.containerURL(forSecurityApplicationGroupIdentifier: group)
    else {
      throw VpnFailure(code: "vpn_app_group_unavailable")
    }
    var directory = container.appendingPathComponent("AckTierVPN", isDirectory: true)
    try files.createDirectory(
      at: directory, withIntermediateDirectories: true,
      attributes: [
        .posixPermissions: 0o700,
        .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
      ]
    )
    var attributes = URLResourceValues()
    attributes.isExcludedFromBackup = true
    try directory.setResourceValues(attributes)
    return directory
  }

  private static func execute(_ action: String, _ arguments: [String: Any]) throws -> Data {
    var request = arguments
    request["action"] = action
    request["directory"] = try directory.get().path

    var input = try JSONSerialization.data(withJSONObject: request)
    guard let raw = input.withUnsafeMutableBytes({ bytes in
      AckTierRequest(bytes.baseAddress, Int32(bytes.count))
    }) else {
      throw VpnFailure(code: "invalid_response")
    }
    defer { free(raw) }
    return Data(bytes: raw, count: strlen(raw))
  }

  static func rawReply(_ action: String, _ arguments: [String: Any] = [:]) throws -> [String: Any] {
    let data = try execute(action, arguments)
    guard let reply = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      throw VpnFailure(code: "invalid_response")
    }
    if let code = reply["code"] as? String, !code.isEmpty {
      throw VpnFailure(code: code, detail: reply["detail"] as? String)
    }
    return reply
  }

  static func call(_ action: String, _ arguments: [String: Any] = [:]) throws -> VpnStatus {
    let data = try execute(action, arguments)
    let response = try JSONDecoder().decode(Reply.self, from: data)
    if let code = response.code {
      throw VpnFailure(code: code, detail: response.detail)
    }
    guard let status = response.status else {
      throw VpnFailure(code: "invalid_response")
    }
    return status
  }

  static func encodeJSON(_ object: [String: Any]) throws -> String {
    let data = try JSONSerialization.data(withJSONObject: object)
    return String(decoding: data, as: UTF8.self)
  }
}
