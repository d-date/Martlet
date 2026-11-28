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
    if let raw = environment["SOURCE_DATE_EPOCH"], let seconds = parseEpochSeconds(raw) {
      return Date(timeIntervalSince1970: TimeInterval(seconds))
    }
    return await gitCommitTime() ?? Date(timeIntervalSince1970: 0)
  }
}

/// Non-negative integer of ASCII digits only; `Int64` parsing rejects overflow.
private func parseEpochSeconds(_ raw: String) -> Int64? {
  guard !raw.isEmpty, raw.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }) else { return nil }
  return Int64(raw)
}

/// SHA-256 hex over a canonical, order-independent rendering of everything that affects encoded
/// output, metadata included. Diagnostics are not encoded, so they are excluded. Every field is
/// length-prefixed so no value can collide with a separator.
public func contentDigest(_ doc: SBOMDocument, format: String, meta: DocumentMetadata) -> String {
  func field(_ s: String?) -> String { s.map { "\($0.utf8.count):\($0)" } ?? "-" }
  func line(_ tag: String, _ fields: [String?]) -> String {
    ([tag] + fields.map(field)).joined(separator: " ")
  }
  func componentLine(_ tag: String, _ c: Component) -> String {
    let hashes = c.hashes.sorted().map { "\($0.algorithm.rawValue):\($0.hex)" }
    // CycloneDX lists known leaves by where a component was found.
    let foundIn = c.foundIn.map(\.string).sorted()
    return line(
      tag,
      [
        c.id.rawValue, c.name, c.version, c.purl?.description, c.kind.rawValue,
        String(c.scope.rawValue), String(hashes.count),
      ] + hashes + [
        c.license?.declared, c.license?.concluded, c.vcs.map { publishableVCSURL($0.url) }, c.vcs?.revision,
        c.parent?.rawValue, String(foundIn.count),
      ] + foundIn)
  }
  func completeness(_ c: Completeness) -> [String?] {
    switch c {
    case .complete: ["complete"]
    case .incomplete(let reason): ["incomplete", reason]
    case .unknown: ["unknown"]
    }
  }

  var lines = [
    line("format", [format]), line("meta", [encodedDate(meta.timestamp), meta.toolVersion]),
    componentLine("root", doc.root),
  ]
  for id in doc.inventory.components.keys.sorted() {
    lines.append(componentLine("component", doc.inventory.components[id]!))
  }
  for from in doc.inventory.edges.keys.sorted() {
    for to in doc.inventory.edges[from]!.sorted() {
      lines.append(line("edge", [from.rawValue, to.rawValue]))
    }
  }
  let sections = doc.inventory.sections.map { s in
    line(
      "section",
      [
        s.ecosystem.rawValue, s.source.string, s.project.string,
        String(s.roots.count),
      ] + s.roots.map(\.rawValue).sorted() + completeness(s.completeness))
  }
  lines += sections.sorted()
  let digest = SHA256.hash(data: Data(lines.joined(separator: "\n").utf8))
  return digest.map { String(format: "%02x", $0) }.joined()
}

/// Lowercase `urn:uuid:` form for encoders (Foundation prints uppercase).
public func urnUUID(_ u: UUID) -> String { "urn:uuid:" + u.uuidString.lowercased() }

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
