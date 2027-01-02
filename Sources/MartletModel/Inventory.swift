public enum Completeness: Sendable, Equatable {
  case complete
  case incomplete(reason: String)
  case unknown
}

public struct Diagnostic: Sendable, Equatable {
  /// `note` is context about a result that is not a gap in it, so `--fail-on warning` ignores it.
  public enum Severity: Sendable { case note, warning, error }

  public let severity: Severity
  public let source: RelativePath?
  public let message: String

  public init(severity: Severity, source: RelativePath?, message: String) {
    self.severity = severity
    self.source = source
    self.message = message
  }

  /// Why an input was skipped: `Skipped: <reason>`.
  public static func skipped(_ reason: String, severity: Severity = .error, source: RelativePath) -> Diagnostic {
    Diagnostic(severity: severity, source: source, message: "Skipped: \(reason)")
  }

  public static func skipped(_ error: any Error, source: RelativePath) -> Diagnostic {
    skipped(plainDescription(error), source: source)
  }

  /// The reason given for an entry the walk could not read.
  public static let cannotBeRead = "cannot be read"
}

/// Where a component's files should be: a directory relative to the scan root, or to the SourcePackages
/// directory given with `--source-packages` (Xcode's package checkouts, outside the scan root).
public enum PackageLocation: Hashable, Sendable {
  case scan(RelativePath)
  case sourcePackages(RelativePath)
}

/// What one cataloger found in one input file.
public struct CatalogResult: Sendable {
  public let ecosystem: Ecosystem
  public let source: RelativePath
  public let roots: [ComponentID]
  public let components: [Component]
  public let edges: [ComponentID: Set<ComponentID>]
  public let completeness: Completeness
  public let diagnostics: [Diagnostic]
  /// Project directory this result belongs to; `nil` means the directory containing `source`.
  public let project: RelativePath?
  /// Where each component's files should be, so its license file can be read: every install, sorted.
  /// Catalogers record it without I/O, so a directory may not exist. `Inventory.merge` does not read it.
  public let packageDirectories: [ComponentID: [PackageLocation]]

  public init(
    ecosystem: Ecosystem, source: RelativePath, roots: [ComponentID], components: [Component],
    edges: [ComponentID: Set<ComponentID>], completeness: Completeness,
    diagnostics: [Diagnostic] = [], project: RelativePath? = nil,
    packageDirectories: [ComponentID: [PackageLocation]] = [:]
  ) {
    self.project = project
    self.packageDirectories = packageDirectories
    self.ecosystem = ecosystem
    self.source = source
    self.roots = roots
    self.components = components
    self.edges = edges
    self.completeness = completeness
    self.diagnostics = diagnostics
  }

  /// No components and `.unknown` completeness: the section an input would have filled, kept so the gap
  /// stays visible.
  public static func unknown(
    ecosystem: Ecosystem, source: RelativePath, diagnostics: [Diagnostic] = [], project: RelativePath? = nil
  ) -> CatalogResult {
    CatalogResult(
      ecosystem: ecosystem, source: source, roots: [], components: [], edges: [:], completeness: .unknown,
      diagnostics: diagnostics, project: project)
  }

  public func adding(diagnostics more: [Diagnostic]) -> CatalogResult {
    replacing(diagnostics: diagnostics + more)
  }

  public func prepending(diagnostics more: [Diagnostic]) -> CatalogResult {
    replacing(diagnostics: more + diagnostics)
  }

  public func replacing(components: [Component]) -> CatalogResult {
    CatalogResult(
      ecosystem: ecosystem, source: source, roots: roots, components: components, edges: edges,
      completeness: completeness, diagnostics: diagnostics, project: project, packageDirectories: packageDirectories)
  }

  public func replacing(packageDirectories: [ComponentID: [PackageLocation]]) -> CatalogResult {
    CatalogResult(
      ecosystem: ecosystem, source: source, roots: roots, components: components, edges: edges,
      completeness: completeness, diagnostics: diagnostics, project: project, packageDirectories: packageDirectories)
  }

  private func replacing(diagnostics: [Diagnostic]) -> CatalogResult {
    CatalogResult(
      ecosystem: ecosystem, source: source, roots: roots, components: components, edges: edges,
      completeness: completeness, diagnostics: diagnostics, project: project, packageDirectories: packageDirectories)
  }
}

public struct Inventory: Sendable, Equatable {
  public struct Section: Sendable, Equatable {
    public let ecosystem: Ecosystem
    public let source: RelativePath
    /// Directory containing `source`.
    public let project: RelativePath
    public let roots: [ComponentID]
    public let completeness: Completeness
    /// The components `source` lists, with the scope it gives each; the merged component may differ.
    public let scopes: [ComponentID: Scope]
    /// The edges `source` records; the merged inventory also has those of other sources.
    public let edges: [ComponentID: Set<ComponentID>]

    public init(
      ecosystem: Ecosystem, source: RelativePath, project: RelativePath, roots: [ComponentID],
      completeness: Completeness, scopes: [ComponentID: Scope] = [:], edges: [ComponentID: Set<ComponentID>] = [:]
    ) {
      self.ecosystem = ecosystem
      self.source = source
      self.project = project
      self.roots = roots
      self.completeness = completeness
      self.scopes = scopes
      self.edges = edges
    }
  }

  public private(set) var components: [ComponentID: Component] = [:]
  public private(set) var edges: [ComponentID: Set<ComponentID>] = [:]
  public private(set) var sections: [Section] = []

  public init() {}

  /// Insert a component, or fold it into an existing one with the same ID (see `merge`).
  public mutating func insert(_ incoming: Component) {
    guard var existing = components[incoming.id] else {
      components[incoming.id] = Self.droppingLicenseOfDifferentCopies(incoming)
      return
    }
    existing.foundIn.formUnion(incoming.foundIn)
    existing.hashes.formUnion(incoming.hashes)
    existing.scope = max(existing.scope, incoming.scope)
    existing.purl = Self.smaller(existing.purl, incoming.purl)
    existing.name = min(existing.name, incoming.name)
    existing.version = Self.smaller(existing.version, incoming.version)
    existing.kind = min(existing.kind.rawValue, incoming.kind.rawValue) == existing.kind.rawValue
      ? existing.kind : incoming.kind
    existing.parent = Self.smaller(existing.parent, incoming.parent)
    // For one repository, a known revision beats an unknown one, as a non-nil scalar beats nil.
    // URLs that differ only in credentials name the same repository; the raw URL breaks ties.
    existing.vcs = Self.smaller(existing.vcs, incoming.vcs) {
      (removingUserinfo($0.url), $0.revision == nil ? 1 : 0, $0.revision ?? "", $0.url)
        < (removingUserinfo($1.url), $1.revision == nil ? 1 : 0, $1.revision ?? "", $1.url)
    }
    if existing.license != nil || incoming.license != nil {
      let a = existing.license?.concluded
      let b = incoming.license?.concluded
      existing.license = LicenseInfo(
        declared: Self.smaller(existing.license?.declared, incoming.license?.declared),
        concluded: Self.smaller(a, b),
        inconclusive: existing.license?.inconclusive == true || incoming.license?.inconclusive == true
          || (a != nil && b != nil && a != b))
    }
    components[incoming.id] = Self.droppingLicenseOfDifferentCopies(existing)
  }

  /// `c` without its license when it holds two hashes of one algorithm: its copies are different packages.
  /// Hashes only grow, so every later merge drops the license again.
  private static func droppingLicenseOfDifferentCopies(_ c: Component) -> Component {
    guard c.license != nil, Set(c.hashes.map(\.algorithm)).count < c.hashes.count else { return c }
    var dropped = c
    dropped.license = LicenseInfo(inconclusive: true)
    return dropped
  }

  public mutating func addEdge(from: ComponentID, to: ComponentID) {
    edges[from, default: []].insert(to)
  }

  /// Merge rules are commutative so the result does not depend on input order: evidence is
  /// unioned, `scope` is the max, and scalar fields take the smaller non-nil value, except that a
  /// license concluded two different ways, or inconclusive anywhere, is concluded nowhere. Copies with two
  /// hashes of one algorithm are different packages under one ID, so the component keeps no license.
  public mutating func merge(_ r: CatalogResult) {
    for incoming in r.components { insert(incoming) }
    for (from, tos) in r.edges { edges[from, default: []].formUnion(tos) }
    let section = Section(
      ecosystem: r.ecosystem, source: r.source, project: r.project ?? r.source.directory,
      roots: r.roots, completeness: r.completeness,
      scopes: Dictionary(r.components.map { ($0.id, $0.scope) }, uniquingKeysWith: max), edges: r.edges)
    let at = sections.firstIndex { Self.sectionKey(section).lexicographicallyPrecedes(Self.sectionKey($0)) } ?? sections.endIndex
    sections.insert(section, at: at)
  }

  private static func sectionKey(_ s: Section) -> [String] {
    [
      String(Ecosystem.allCases.firstIndex(of: s.ecosystem)!), s.source.string, s.project.string,
      s.roots.map(\.rawValue).joined(separator: "\n"), "\(s.completeness)",
    ]
  }

  private static func smaller<T: Comparable>(_ a: T?, _ b: T?) -> T? {
    smaller(a, b) { $0 < $1 }
  }

  private static func smaller<T>(_ a: T?, _ b: T?, by less: (T, T) -> Bool) -> T? {
    guard let a else { return b }
    guard let b else { return a }
    return less(b, a) ? b : a
  }
}
