public enum Completeness: Sendable, Equatable {
  case complete
  case incomplete(reason: String)
  case unknown
}

public struct Diagnostic: Sendable, Equatable {
  public enum Severity: Sendable { case warning, error }

  public let severity: Severity
  public let source: RelativePath?
  public let message: String

  public init(severity: Severity, source: RelativePath?, message: String) {
    self.severity = severity
    self.source = source
    self.message = message
  }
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

  public init(
    ecosystem: Ecosystem, source: RelativePath, roots: [ComponentID], components: [Component],
    edges: [ComponentID: Set<ComponentID>], completeness: Completeness,
    diagnostics: [Diagnostic] = []
  ) {
    self.ecosystem = ecosystem
    self.source = source
    self.roots = roots
    self.components = components
    self.edges = edges
    self.completeness = completeness
    self.diagnostics = diagnostics
  }
}

public struct Inventory: Sendable {
  public struct Section: Sendable {
    public let ecosystem: Ecosystem
    public let source: RelativePath
    /// Directory containing `source`.
    public let project: RelativePath
    public let roots: [ComponentID]
    public let completeness: Completeness

    public init(
      ecosystem: Ecosystem, source: RelativePath, project: RelativePath, roots: [ComponentID],
      completeness: Completeness
    ) {
      self.ecosystem = ecosystem
      self.source = source
      self.project = project
      self.roots = roots
      self.completeness = completeness
    }
  }

  public private(set) var components: [ComponentID: Component] = [:]
  public private(set) var edges: [ComponentID: Set<ComponentID>] = [:]
  public private(set) var sections: [Section] = []

  public init() {}

  /// Same ID: union `foundIn`/`hashes`, max `scope`, keep the existing `version`/`license`/`vcs`
  /// unless it is nil. Edges are unioned.
  public mutating func merge(_ r: CatalogResult) {
    for incoming in r.components {
      guard var existing = components[incoming.id] else {
        components[incoming.id] = incoming
        continue
      }
      existing.foundIn.formUnion(incoming.foundIn)
      existing.hashes.formUnion(incoming.hashes)
      existing.scope = max(existing.scope, incoming.scope)
      existing.version = existing.version ?? incoming.version
      existing.license = existing.license ?? incoming.license
      existing.vcs = existing.vcs ?? incoming.vcs
      components[incoming.id] = existing
    }
    for (from, tos) in r.edges { edges[from, default: []].formUnion(tos) }
    sections.append(
      Section(
        ecosystem: r.ecosystem, source: r.source, project: r.source.directory, roots: r.roots,
        completeness: r.completeness))
  }
}
