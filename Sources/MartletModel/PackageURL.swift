/// Package types Martlet can emit. More cases are added as cataloger support lands.
public enum PurlType: String, Sendable, CaseIterable {
  case swift
  case npm
  case maven
  case nuget
  case golang

  /// purl-spec requires a namespace for these types: the host and path, or the Maven group.
  var requiresNamespace: Bool { self == .swift || self == .maven || self == .golang }
}

public enum PurlError: Error, Equatable, Sendable {
  /// The string does not start with `pkg:`.
  case notAPurl
  case unsupportedType(String)
  case missingName
  /// The type requires a namespace (swift, maven, golang) but none was given.
  case missingNamespace
  /// Bad percent-escape, empty/duplicate qualifier key, or a segment that decodes to contain `/`.
  case malformed(String)
}

/// A Package URL (https://github.com/package-url/purl-spec) in canonical form.
///
/// Normalization happens in `init`, so equal packages compare equal:
/// qualifier keys are lowercased, empty qualifier values and empty/`.`/`..` subpath segments are
/// dropped. Namespaces and names keep their case: purl-spec treats both npm and Swift names as
/// case-sensitive, and legacy npm packages such as `JSONStream` have uppercase names.
public struct PackageURL: Hashable, Comparable, Sendable, CustomStringConvertible {
  public let type: PurlType
  /// Slash-joined namespace segments, decoded. `nil` when absent.
  public let namespace: String?
  public let name: String
  public let version: String?
  public let qualifiers: [String: String]
  public let subpath: String?

  public init(
    type: PurlType, namespace: String?, name: String, version: String?,
    qualifiers: [String: String] = [:], subpath: String? = nil
  ) {
    self.type = type
    let namespaceSegments = (namespace ?? "").split(separator: "/")
    self.namespace = namespaceSegments.isEmpty ? nil : namespaceSegments.joined(separator: "/")
    self.name = name
    self.version = version.flatMap { $0.isEmpty ? nil : $0 }
    // Keys that differ only in case collide once lowercased; the smallest original key wins, so the
    // result does not depend on dictionary order.
    var normalized: [String: String] = [:]
    for (key, value) in qualifiers.sorted(by: { $0.key < $1.key }) where !value.isEmpty {
      normalized[key.lowercased()] = normalized[key.lowercased()] ?? value
    }
    self.qualifiers = normalized
    let subpathSegments = (subpath ?? "").split(separator: "/").map(String.init).filter {
      $0 != "." && $0 != ".."
    }
    self.subpath = subpathSegments.isEmpty ? nil : subpathSegments.joined(separator: "/")
  }

  public var description: String {
    var out = "pkg:\(type.rawValue)/"
    if let namespace { out += PurlCoding.encodePath(namespace) + "/" }
    out += PurlCoding.encode(name)
    if let version { out += "@" + PurlCoding.encode(version) }
    if !qualifiers.isEmpty {
      out += "?" + qualifiers.sorted { $0.key < $1.key }
        .map { "\($0.key)=\(PurlCoding.encode($0.value))" }.joined(separator: "&")
    }
    if let subpath { out += "#" + PurlCoding.encodePath(subpath) }
    return out
  }

  public static func < (lhs: PackageURL, rhs: PackageURL) -> Bool {
    lhs.description < rhs.description
  }

  // MARK: Parsing

  public init(parsing string: String) throws(PurlError) {
    guard string.lowercased().hasPrefix("pkg:") else { throw .notAPurl }
    var rest = Substring(string.dropFirst(4))

    var subpath: String?
    if let hash = rest.firstIndex(of: "#") {
      let raw = rest[rest.index(after: hash)...]
      rest = rest[..<hash]
      subpath = try PurlCoding.decodePath(raw)
    }

    var qualifiers: [String: String] = [:]
    if let question = rest.firstIndex(of: "?") {
      let raw = rest[rest.index(after: question)...]
      rest = rest[..<question]
      for pair in raw.split(separator: "&") {
        guard let eq = pair.firstIndex(of: "=") else {
          throw .malformed("qualifier without '=': \(pair)")
        }
        let key = pair[..<eq].lowercased()
        let value = try PurlCoding.decode(pair[pair.index(after: eq)...])
        guard !key.isEmpty else { throw .malformed("empty qualifier key") }
        // ECMA-427: a key starts with an ASCII letter, holds only letters, digits, '.', '-' or '_',
        // and is never percent-encoded.
        guard key.first!.isASCII, key.first!.isLetter,
              key.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".-_".contains($0)) })
        else { throw .malformed("invalid qualifier key: \(key)") }
        guard qualifiers[key] == nil else { throw .malformed("duplicate qualifier: \(key)") }
        qualifiers[key] = value
      }
    }

    while rest.hasPrefix("/") { rest = rest.dropFirst() }
    guard let slash = rest.firstIndex(of: "/") else { throw .missingName }
    let typeString = rest[..<slash].lowercased()
    guard let type = PurlType(rawValue: typeString) else { throw .unsupportedType(typeString) }
    rest = rest[rest.index(after: slash)...]

    // The version separator is the rightmost '@'; '@' inside a name or scope is encoded as %40.
    var version: String?
    if let at = rest.lastIndex(of: "@") {
      version = try PurlCoding.decode(rest[rest.index(after: at)...])
      rest = rest[..<at]
    }

    var segments = rest.split(separator: "/")
    guard let rawName = segments.popLast() else { throw .missingName }
    let name = try PurlCoding.decodeSegment(rawName)
    let namespace = segments.isEmpty ? nil : try PurlCoding.decodePath(segments)
    // A Go module path may be a bare domain such as `example.com`, which has no namespace.
    if type.requiresNamespace && namespace == nil && !(type == .golang && name.contains(".")) {
      throw .missingNamespace
    }

    self.init(
      type: type, namespace: namespace, name: name, version: version,
      qualifiers: qualifiers, subpath: subpath)
  }

  // MARK: Factories

  /// Builds `pkg:swift/<host>/<owner...>/<repo>` from a git remote URL.
  /// Accepts `https://`, `http://`, `git://`, `ssh://` and scp-style `[user[:password]@]host:owner/repo`, where a
  /// single-letter host is a Windows drive instead. A URI's query and fragment are dropped; an scp-style path
  /// has none, so its `?` and `#` stay in the name. The host may be a bracketed IPv6 literal.
  /// The host is lowercased; owner and repo keep their case. A non-default port stays with the host
  /// (`host:8443`, ':' unencoded per ECMA-427), since it names another server. Returns nil when the URL
  /// has no host, a non-numeric port, fewer than two path segments, or a URI path segment that does not
  /// percent-decode to a plain segment.
  public static func swift(gitURL: String, version: String?) -> PackageURL? {
    guard !gitURL.contains("\\") else { return nil }
    // Userinfo first: a scp-style `user:password@host:path` has a ':' before the host's.
    let gitURL = removingUserinfo(gitURL)
    var authority: Substring
    var path: Substring
    var scheme = ""

    if let schemeEnd = schemeSeparator(gitURL) {
      scheme = gitURL[..<schemeEnd.lowerBound].lowercased()
      let afterScheme = gitURL[schemeEnd.upperBound...]
      guard let slash = afterScheme.firstIndex(of: "/") else { return nil }
      authority = afterScheme[..<slash]
      path = afterScheme[slash...]
      if let cut = path.firstIndex(where: { $0 == "?" || $0 == "#" }) { path = path[..<cut] }
    } else if let scp = scpParts(gitURL) {
      (authority, path) = scp
    } else {
      return nil
    }

    if let at = authority.lastIndex(of: "@") { authority = authority[authority.index(after: at)...] }
    var port: Int?
    if let colon = firstIndex(of: ":", outsideBracketsIn: authority) {
      let digits = authority[authority.index(after: colon)...]
      // An empty port means the scheme's default.
      if !digits.isEmpty {
        guard digits.allSatisfy({ $0.isASCII && $0.isNumber }), let number = Int(digits) else { return nil }
        port = number
      }
      authority = authority[..<colon]
    }
    guard !authority.isEmpty, !authority.contains(where: \.isWhitespace) else { return nil }
    let defaultPorts = ["https": 443, "http": 80, "ssh": 22, "git": 9418]
    let host = authority.lowercased() + (port.map { $0 == defaultPorts[scheme] ? "" : ":\($0)" } ?? "")

    // A URI path is percent-encoded and is decoded once here, since the purl encodes it again; an
    // scp-style path is not a URI, so its '%' is literal.
    var segments = path.split(separator: "/").map(String.init)
    if !scheme.isEmpty {
      guard let decoded = try? segments.map({ segment throws(PurlError) in try PurlCoding.decodeSegment(Substring(segment)) })
      else { return nil }
      segments = decoded
    }
    if let last = segments.last, last.hasSuffix(".git") {
      segments[segments.count - 1] = String(last.dropLast(4))
    }
    guard segments.count >= 2, !segments.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." })
    else { return nil }

    let name = segments.removeLast()
    let namespace = ([host] + segments).joined(separator: "/")
    return PackageURL(type: .swift, namespace: namespace, name: name, version: version)
  }

  /// `pkg:swift/<scope>/<name>` for Swift Package Registry packages.
  public static func swiftRegistry(scope: String, name: String, version: String?) -> PackageURL {
    PackageURL(type: .swift, namespace: scope, name: name, version: version)
  }

  /// `@scope/name` becomes namespace `@scope`, name `name`, both with their case kept.
  public static func npm(name: String, version: String?) -> PackageURL {
    if name.hasPrefix("@"), let slash = name.firstIndex(of: "/") {
      return PackageURL(
        type: .npm, namespace: String(name[..<slash]),
        name: String(name[name.index(after: slash)...]), version: version)
    }
    return PackageURL(type: .npm, namespace: nil, name: name, version: version)
  }

  /// `pkg:maven/<group>/<artifact>@<version>`.
  public static func maven(group: String, artifact: String, version: String?) -> PackageURL {
    PackageURL(type: .maven, namespace: group, name: artifact, version: version)
  }

  /// `pkg:nuget/<id>@<version>`. NuGet ids are case-insensitive; the case is kept as written.
  public static func nuget(id: String, version: String?) -> PackageURL {
    PackageURL(type: .nuget, namespace: nil, name: id, version: version)
  }

  /// `pkg:golang/<host>/<path>/<last>@<version>` from a module path such as `golang.org/x/crypto`, or
  /// `pkg:golang/<domain>@<version>` for a bare domain such as `example.com`. nil for a path whose first
  /// element has no dot, which no fetchable module has.
  public static func golang(module: String, version: String?) -> PackageURL? {
    guard let slash = module.lastIndex(of: "/") else {
      return module.contains(".") ? PackageURL(type: .golang, namespace: nil, name: module, version: version) : nil
    }
    return PackageURL(
      type: .golang, namespace: String(module[..<slash]), name: String(module[module.index(after: slash)...]),
      version: version)
  }
}

/// Percent-encoding per purl-spec: everything except unreserved characters and `:` is escaped.
enum PurlCoding {
  private static let hex = Array("0123456789ABCDEF".utf8)

  private static func isSafe(_ byte: UInt8) -> Bool {
    switch byte {
    case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
      UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "."), UInt8(ascii: "-"),
      UInt8(ascii: "_"), UInt8(ascii: "~"), UInt8(ascii: ":"):
      return true
    default:
      return false
    }
  }

  static func encode(_ string: String) -> String {
    var out: [UInt8] = []
    for byte in string.utf8 {
      if isSafe(byte) {
        out.append(byte)
      } else {
        out.append(UInt8(ascii: "%"))
        out.append(hex[Int(byte >> 4)])
        out.append(hex[Int(byte & 0xF)])
      }
    }
    return String(decoding: out, as: UTF8.self)
  }

  /// Encodes each `/`-separated segment, keeping the separators.
  static func encodePath(_ path: String) -> String {
    path.split(separator: "/").map { encode(String($0)) }.joined(separator: "/")
  }

  static func decode(_ string: Substring) throws(PurlError) -> String {
    let bytes = Array(string.utf8)
    var out: [UInt8] = []
    var i = 0
    while i < bytes.count {
      if bytes[i] == UInt8(ascii: "%") {
        guard i + 2 < bytes.count, let hi = nibble(bytes[i + 1]), let lo = nibble(bytes[i + 2])
        else { throw .malformed("bad percent-escape in \(string)") }
        out.append(hi << 4 | lo)
        i += 3
      } else {
        out.append(bytes[i])
        i += 1
      }
    }
    // Invalid UTF-8 is replaced with U+FFFD on decoding, which changes the byte count.
    let decoded = String(decoding: out, as: UTF8.self)
    guard decoded.utf8.elementsEqual(out) else { throw .malformed("invalid UTF-8 in \(string)") }
    return decoded
  }

  /// Decodes `/`-separated segments and rejoins them with `/`.
  static func decodePath(_ path: some Collection<Substring>) throws(PurlError) -> String {
    var decoded: [String] = []
    for segment in path { decoded.append(try decodeSegment(segment)) }
    return decoded.joined(separator: "/")
  }

  static func decodePath(_ path: Substring) throws(PurlError) -> String {
    try decodePath(path.split(separator: "/"))
  }

  /// Decodes one path segment; an encoded `/` would silently change the structure, so reject it.
  static func decodeSegment(_ segment: Substring) throws(PurlError) -> String {
    let decoded = try decode(segment)
    if decoded.contains("/") { throw .malformed("encoded '/' in segment \(segment)") }
    return decoded
  }

  private static func nibble(_ byte: UInt8) -> UInt8? {
    switch byte {
    case UInt8(ascii: "0")...UInt8(ascii: "9"): return byte - UInt8(ascii: "0")
    case UInt8(ascii: "a")...UInt8(ascii: "f"): return byte - UInt8(ascii: "a") + 10
    case UInt8(ascii: "A")...UInt8(ascii: "F"): return byte - UInt8(ascii: "A") + 10
    default: return nil
    }
  }
}
