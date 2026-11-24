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
    let dropped = includeDev ? [] : devOnly(ordered)

    var inventory = Inventory()
    for r in ordered {
      inventory.merge(prune(r, dropping: dropped, topID: topID, rootName: rootName))
    }

    inventory.insert(Component(id: topID, name: rootName, kind: .application))
    for r in ordered {
      let project = r.project ?? r.source.directory
      let projectID = ComponentID.local(project)
      if projectID != topID {
        // A SwiftPM root package already sits at this ID; keep its name and only fix the kind.
        let name = inventory.components[projectID]?.name ?? String(project.string.split(separator: "/").last!)
        inventory.insert(Component(id: projectID, name: name, kind: .application))
        inventory.addEdge(from: topID, to: projectID)
      }
      for root in r.roots where root != projectID && !dropped.contains(root) {
        inventory.addEdge(from: projectID, to: root)
      }
    }

    return SBOMDocument(
      root: inventory.components[topID]!, inventory: inventory, diagnostics: ordered.flatMap(\.diagnostics))
  }

  /// Components whose merged scope is `.optional`: only npm dev dependencies are, in this plan.
  private static func devOnly(_ results: [CatalogResult]) -> Set<ComponentID> {
    var probe = Inventory()
    for r in results { probe.merge(r) }
    return Set(probe.components.values.filter { $0.scope == .optional }.map(\.id))
  }

  /// Drops `dropped` components and every edge touching them, and names a component at the scan root
  /// `rootName` (the merge would otherwise keep the smaller of two names).
  private static func prune(
    _ r: CatalogResult, dropping dropped: Set<ComponentID>, topID: ComponentID, rootName: String
  ) -> CatalogResult {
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
      project: r.project)
  }
}
