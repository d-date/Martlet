import MartletModel

/// Folds per-file catalog results into one document rooted at a synthetic top-level component.
///
/// Each project directory (design §6.6) becomes a `.application` component with an edge from the top
/// level and edges to its results' roots. A project at the scan root is the top level itself.
public enum DocumentAssembler {
  public static func assemble(results: [CatalogResult], rootName: String, includeDev: Bool) -> SBOMDocument {
    let topID = ComponentID.local(RelativePath("."))
    // Inventory merging is order-independent; diagnostics are not, so fix their order here.
    let ordered = results.sorted { ($0.source, $0.ecosystem) < ($1.source, $1.ecosystem) }
    let pruned = ordered.map { prune($0, includeDev: includeDev, topID: topID, rootName: rootName) }

    var inventory = Inventory()
    for r in pruned { inventory.merge(r) }

    inventory.insert(Component(id: topID, name: rootName, kind: .application))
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
      root: inventory.components[topID]!, inventory: inventory, diagnostics: ordered.flatMap(\.diagnostics))
  }

  /// Without `includeDev`, drops this result's `.optional` components (npm dev dependencies, and Swift test
  /// products with the packages only they use) with every edge and root touching them; another result
  /// that requires the same package keeps it. Names a component at the scan root `rootName` (the merge
  /// would otherwise keep the smaller name).
  private static func prune(
    _ r: CatalogResult, includeDev: Bool, topID: ComponentID, rootName: String
  ) -> CatalogResult {
    let dropped = includeDev ? [] : Set(r.components.filter { $0.scope == .optional }.map(\.id))
    let components = r.components.filter { !dropped.contains($0.id) }.map { c in
      guard c.id == topID else { return c }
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
