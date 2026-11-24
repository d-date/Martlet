import Crypto
import Foundation
import MartletModel

public enum TimestampPolicy: Sendable { case auto, now }

public struct DocumentMetadata: Sendable {
  public let timestamp: Date
  public let toolVersion: String

  public init(timestamp: Date, toolVersion: String) {
    self.timestamp = timestamp
    self.toolVersion = toolVersion
  }
}

/// `auto`: SOURCE_DATE_EPOCH, then the HEAD commit time, then the Unix epoch. `now`: the wall clock.
public func resolveTimestamp(
  _ policy: TimestampPolicy, environment: [String: String],
  gitCommitTime: () async -> Date?
) async -> Date {
  switch policy {
  case .now:
    return Date()
  case .auto:
    if let raw = environment["SOURCE_DATE_EPOCH"], let seconds = TimeInterval(raw), seconds >= 0 {
      return Date(timeIntervalSince1970: seconds)
    }
    return await gitCommitTime() ?? Date(timeIntervalSince1970: 0)
  }
}

/// SHA-256 hex over a canonical, order-independent rendering of the document.
public func contentDigest(_ doc: SBOMDocument, format: String) -> String {
  var lines = ["format:" + format, "root:" + doc.root.id.rawValue]
  for id in doc.inventory.components.keys.sorted() {
    let c = doc.inventory.components[id]!
    let hashes = c.hashes.sorted().map { "\($0.algorithm.rawValue):\($0.hex)" }.joined(separator: ",")
    lines.append("component:\(id.rawValue)|\(c.version ?? "")|\(hashes)")
  }
  for from in doc.inventory.edges.keys.sorted() {
    for to in doc.inventory.edges[from]!.sorted() {
      lines.append("edge:\(from.rawValue)->\(to.rawValue)")
    }
  }
  let digest = SHA256.hash(data: Data(lines.joined(separator: "\n").utf8))
  return digest.map { String(format: "%02x", $0) }.joined()
}

extension UUID {
  public static let martlet = UUID(uuidString: "6f1d3c2e-5a4b-4e8f-9c7d-2b1a0e9f8d7c")!
}

/// RFC 9562 section 5.5 name-based UUID using SHA-1.
public func uuidV5(namespace: UUID, name: String) -> UUID {
  var input = withUnsafeBytes(of: namespace.uuid) { Data($0) }
  input.append(Data(name.utf8))
  var bytes = Array(Insecure.SHA1.hash(data: input).prefix(16))
  bytes[6] = (bytes[6] & 0x0F) | 0x50
  bytes[8] = (bytes[8] & 0x3F) | 0x80
  return UUID(
    uuid: (
      bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
      bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}
