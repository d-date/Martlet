import MartletModel

/// Folds per-file catalog results into one document rooted at a top-level component.
///
/// Each project directory (design §6.6) becomes a `.application` component with an edge from the top
/// level and edges to its results' roots. A project at `top` is the top level itself.
public enum DocumentAssembler {
  /// - Parameter top: The project the document is about. At the scan root (`.`, the default) the top
  ///   level is a synthetic component named `rootName`, even where a result already has one there. For
  ///   any other project an existing component (a SwiftPM root package) is kept as it is, and one is
  ///   made only when none exists, named `rootName`.
  public static func assemble(
    results: [CatalogResult], rootName: String, includeDev: Bool, top: RelativePath = RelativePath(".")
  ) -> SBOMDocument {
    let topID = ComponentID.local(top)
    let renamesTop = top == RelativePath(".")
    // Inventory merging is order-independent; diagnostics are not, so fix their order here.
    let ordered = results.sorted { ($0.source, $0.ecosystem) < ($1.source, $1.ecosystem) }
    let (pruned, conflicts) = withoutConflictingConclusions(
      ordered.map { prune($0, includeDev: includeDev, topID: topID, rootName: renamesTop ? rootName : nil) })

    var inventory = Inventory()
    for r in pruned { inventory.merge(r) }

    if renamesTop || inventory.components[topID] == nil {
      inventory.insert(Component(id: topID, name: rootName, kind: .application))
    }
    for r in pruned {
      let project = r.project ?? r.source.directory
      let projectID = ComponentID.local(project)
      if projectID != topID {
        // A component already at this ID (a SwiftPM root package or a path dependency) is the project as is.
        if inventory.components[projectID] == nil {
          inventory.insert(Component(id: projectID, name: project.lastComponent, kind: .application))
        }
        inventory.addEdge(from: topID, to: projectID)
      }
      for root in r.roots where root != projectID {
        inventory.addEdge(from: projectID, to: root)
      }
    }

    return SBOMDocument(
      root: inventory.components[topID]!, inventory: inventory,
      diagnostics: ordered.flatMap(\.diagnostics) + conflicts)
  }

  /// `results` with no concluded license on a component whose installs conclude different ones (the
  /// merge would keep the smaller), and a note for each such component.
  private static func withoutConflictingConclusions(_ results: [CatalogResult]) -> ([CatalogResult], [Diagnostic]) {
    var concluded: [ComponentID: Set<String>] = [:]
    for r in results {
      for c in r.components {
        if let expression = c.license?.concluded { concluded[c.id, default: []].insert(expression) }
      }
    }
    let conflicting = concluded.filter { $0.value.count > 1 }
    guard !conflicting.isEmpty else { return (results, []) }
    let cleared = results.map { r in
      r.replacing(
        components: r.components.map { c in
          guard conflicting[c.id] != nil, let license = c.license else { return c }
          var cleared = c
          cleared.license = license.declared.map { LicenseInfo(declared: $0) }
          return cleared
        })
    }
    let notes = conflicting.keys.sorted().map { id in
      Diagnostic(
        severity: .note, source: nil,
        message: "Installs of \(id.rawValue) have license files that conclude different licenses: "
          + conflicting[id]!.sorted().joined(separator: ", "))
    }
    return (cleared, notes)
  }

  /// Without `includeDev`, drops this result's `.optional` components (npm dev dependencies, and Swift test
  /// products with the packages only they use) with every edge and root touching them; another result
  /// that requires the same package keeps it. Names a component at `topID` `rootName`, when given (the
  /// merge would otherwise keep the smaller name).
  private static func prune(
    _ r: CatalogResult, includeDev: Bool, topID: ComponentID, rootName: String?
  ) -> CatalogResult {
    let dropped = includeDev ? [] : Set(r.components.filter { $0.scope == .optional }.map(\.id))
    let components = r.components.filter { !dropped.contains($0.id) }.map { c in
      guard c.id == topID, let rootName else { return c }
      var renamed = c
      renamed.name = rootName
      return renamed
    }
    var edges: [ComponentID: Set<ComponentID>] = [:]
    for (from, tos) in r.edges where !dropped.contains(from) {
      let kept = tos.subtracting(dropped)
      if !kept.isEmpty { edges[from] = kept }
    }
    return CatalogResult(
      ecosystem: r.ecosystem, source: r.source, roots: r.roots.filter { !dropped.contains($0) },
      components: components, edges: edges, completeness: r.completeness, diagnostics: r.diagnostics,
      project: r.project, packageDirectories: r.packageDirectories.filter { !dropped.contains($0.key) })
  }
}
