public enum Ecosystem: String, Sendable, CaseIterable, Comparable {
  case swiftpm, xcode, npm, gradle, nuget, go

  public static func < (lhs: Ecosystem, rhs: Ecosystem) -> Bool {
    allCases.firstIndex(of: lhs)! < allCases.firstIndex(of: rhs)!
  }
}

public struct ComponentID: Hashable, Comparable, Sendable {
  public let rawValue: String

  public init(rawValue: String) { self.rawValue = rawValue }

  public static func purl(_ p: PackageURL) -> ComponentID { ComponentID(rawValue: p.description) }

  /// `file:<path>`, with `%` and `#` in the path percent-encoded so it cannot spell the `#product:`
  /// delimiter of `product(_:)`.
  public static func local(_ path: RelativePath) -> ComponentID {
    ComponentID(rawValue: "file:" + path.string.replacing("%", with: "%25").replacing("#", with: "%23"))
  }

  public func product(_ name: String) -> ComponentID {
    ComponentID(rawValue: rawValue + "#product:" + name)
  }

  public static func < (lhs: ComponentID, rhs: ComponentID) -> Bool { lhs.rawValue < rhs.rawValue }
}

public enum ComponentKind: String, Sendable {
  case application, library, framework
}

/// When the same component is seen twice, the larger scope wins.
public enum Scope: Int, Comparable, Sendable {
  case excluded = 0, optional = 1, required = 2

  public static func < (lhs: Scope, rhs: Scope) -> Bool { lhs.rawValue < rhs.rawValue }
}

public struct Hash: Hashable, Comparable, Sendable {
  public enum Algorithm: String, Sendable {
    case sha1 = "SHA-1", sha256 = "SHA-256", sha512 = "SHA-512"
  }

  public let algorithm: Algorithm
  /// Lowercase hex digest.
  public let hex: String

  public init(algorithm: Algorithm, hex: String) {
    self.algorithm = algorithm
    self.hex = hex.lowercased()
  }

  public static func < (lhs: Hash, rhs: Hash) -> Bool {
    (lhs.algorithm.rawValue, lhs.hex) < (rhs.algorithm.rawValue, rhs.hex)
  }
}

/// SPDX expression strings.
public struct LicenseInfo: Hashable, Sendable {
  public private(set) var declared: String?
  public private(set) var concluded: String?
  /// Some copy's license files settle no conclusion, so none is drawn from any copy; merging keeps this.
  public private(set) var inconclusive: Bool

  /// `concluded` is dropped when `inconclusive`.
  public init(declared: String? = nil, concluded: String? = nil, inconclusive: Bool = false) {
    self.declared = declared
    self.concluded = inconclusive ? nil : concluded
    self.inconclusive = inconclusive
  }
}

public struct VCSReference: Hashable, Sendable {
  public let url: String
  public let revision: String?

  public init(url: String, revision: String? = nil) {
    self.url = url
    self.revision = revision
  }
}

public struct Component: Sendable, Equatable {
  public let id: ComponentID
  public var purl: PackageURL?
  public var name: String
  public var version: String?
  public var kind: ComponentKind
  public var scope: Scope
  public var hashes: Set<Hash>
  public var license: LicenseInfo?
  public var vcs: VCSReference?
  public var parent: ComponentID?
  public var foundIn: Set<RelativePath>

  public init(
    id: ComponentID, purl: PackageURL? = nil, name: String, version: String? = nil,
    kind: ComponentKind = .library, scope: Scope = .required, hashes: Set<Hash> = [],
    license: LicenseInfo? = nil, vcs: VCSReference? = nil, parent: ComponentID? = nil,
    foundIn: Set<RelativePath> = []
  ) {
    self.id = id
    self.purl = purl
    self.name = name
    self.version = version
    self.kind = kind
    self.scope = scope
    self.hashes = hashes
    self.license = license
    self.vcs = vcs
    self.parent = parent
    self.foundIn = foundIn
  }
}
