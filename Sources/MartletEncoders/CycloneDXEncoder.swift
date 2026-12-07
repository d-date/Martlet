import Foundation
import MartletModel

/// The CycloneDX versions Martlet writes. 1.7 has the same content as 1.6; 1.5 has no license
/// `acknowledgement`, so it cannot tell a declared license from a concluded one.
public enum CycloneDXVersion: String, Sendable, CaseIterable, Comparable {
  case v1_5 = "1.5", v1_6 = "1.6", v1_7 = "1.7"

  public static func < (lhs: CycloneDXVersion, rhs: CycloneDXVersion) -> Bool {
    allCases.firstIndex(of: lhs)! < allCases.firstIndex(of: rhs)!
  }
}

/// Writes an `SBOMDocument` as CycloneDX JSON. Every array is sorted, so equal input gives equal bytes.
public struct CycloneDXEncoder: Sendable {
  public let version: CycloneDXVersion

  public init(version: CycloneDXVersion = .v1_6) {
    self.version = version
  }

  public func encode(_ doc: SBOMDocument, _ meta: DocumentMetadata) throws -> Data {
    let inventory = doc.inventory
    var children: [ComponentID: [Component]] = [:]
    var topLevel: [Component] = []
    for c in inventory.components.values where c.id != doc.root.id {
      // A product whose parent is missing stays at the top level rather than being dropped.
      if let parent = c.parent, parent == doc.root.id || inventory.components[parent] != nil {
        children[parent, default: []].append(c)
      } else {
        topLevel.append(c)
      }
    }
    // Several sections can describe one project directory; each project gets one composition.
    let projectSections = sectionsByProject(inventory)
    func convert(_ c: Component) -> CDXComponent {
      let completeness = projectSections[c.id, default: []].map {
        CDXProperty(name: "martlet:completeness:\($0.ecosystem.rawValue)", value: describe($0.completeness))
      }
      // Only the root and project directories are first-party; a local product or path dependency
      // is a dependency and keeps its scope.
      return CDXComponent(
        c, isFirstParty: c.id == doc.root.id || projectSections[c.id] != nil,
        acknowledgesLicenses: version != .v1_5, extraProperties: completeness,
        children: children[c.id, default: []].sorted { $0.id < $1.id }.map(convert))
    }

    // CycloneDX 1.6 requires a component known to have no dependencies to be listed with an empty
    // `dependsOn`, and a missing entry means "unknown". A component without edges is known to be a leaf
    // only when every file it was found in belongs to complete sections and, for a project directory
    // (which may have no source of its own), all of its sections are complete. A pin from a
    // Package.resolved (incomplete) or a component with no recorded source stays unlisted. A package
    // with nested products is not a leaf either: SwiftPM records its dependencies on the products.
    let partialSources = Set(inventory.sections.filter { $0.completeness != .complete }.map(\.source))
    let completeSources = Set(inventory.sections.map(\.source)).subtracting(partialSources)
    let knownLeaves = inventory.components.values.filter { c in
      guard inventory.edges[c.id, default: []].isEmpty, children[c.id] == nil else { return false }
      let sections = projectSections[c.id]
      if let sections, !sections.allSatisfy({ $0.completeness == .complete }) { return false }
      return c.foundIn.isEmpty ? sections != nil : c.foundIn.isSubset(of: completeSources)
    }.map(\.id)
    let dependencies =
      inventory.edges.compactMap { from, to in
        to.isEmpty ? nil : CDXDependency(ref: from.rawValue, dependsOn: to.sorted().map(\.rawValue))
      } + knownLeaves.map { CDXDependency(ref: $0.rawValue, dependsOn: []) }
    let compositions = projectSections.keys.sorted().map { project in
      CDXComposition(project: project, completeness: projectSections[project]!.map(\.completeness))
    }

    let bom = CDXBOM(
      schema: "http://cyclonedx.org/schema/bom-\(version.rawValue).schema.json",
      specVersion: version.rawValue,
      serialNumber: urnUUID(
        uuidV5(namespace: .martlet, name: contentDigest(doc, format: "cyclonedx-\(version.rawValue)", meta: meta))),
      metadata: CDXMetadata(
        timestamp: meta.timestamp,
        tools: CDXTools(components: [CDXTool(version: meta.toolVersion)]),
        component: convert(doc.root)),
      components: topLevel.sorted { $0.id < $1.id }.map(convert),
      dependencies: dependencies.sorted { $0.ref < $1.ref },
      compositions: compositions)
    return try encodeJSON(bom)
  }
}

// MARK: - Wire format (the subset of the CycloneDX schema Martlet writes)

private struct CDXBOM: Encodable {
  let schema: String
  let bomFormat = "CycloneDX"
  let specVersion: String
  let serialNumber: String
  let version = 1
  let metadata: CDXMetadata
  let components: [CDXComponent]
  let dependencies: [CDXDependency]
  let compositions: [CDXComposition]

  enum CodingKeys: String, CodingKey {
    case schema = "$schema"
    case bomFormat, specVersion, serialNumber, version, metadata, components, dependencies, compositions
  }
}

private struct CDXMetadata: Encodable {
  let timestamp: Date
  let tools: CDXTools
  let component: CDXComponent
}

private struct CDXTools: Encodable {
  let components: [CDXTool]
}

private struct CDXTool: Encodable {
  let type = "application"
  let name = "martlet"
  let version: String
}

private struct CDXComponent: Encodable {
  let bomRef: String
  let type: String
  let name: String
  let version: String?
  let purl: String?
  let scope: String?
  let hashes: [CDXHash]?
  let licenses: [CDXLicenseChoice]?
  let externalReferences: [CDXExternalReference]?
  let properties: [CDXProperty]?
  let components: [CDXComponent]?

  enum CodingKeys: String, CodingKey {
    case bomRef = "bom-ref"
    case type, name, version, purl, scope, hashes, licenses, externalReferences, properties, components
  }

  init(
    _ c: Component, isFirstParty: Bool, acknowledgesLicenses: Bool, extraProperties: [CDXProperty],
    children: [CDXComponent]
  ) {
    bomRef = c.id.rawValue
    type = c.kind.rawValue
    name = c.name
    version = c.version
    purl = c.purl?.description
    // Scope is a runtime claim about a dependency, so the root and local projects carry none.
    scope =
      if isFirstParty { nil } else {
        switch c.scope {
        case .required: "required"
        case .optional: "optional"
        case .excluded: "excluded"
        }
      }
    hashes = c.hashes.isEmpty ? nil : c.hashes.sorted().map { CDXHash(alg: $0.algorithm.rawValue, content: $0.hex) }
    licenses = c.license.flatMap { CDXLicenseChoice.choices($0, acknowledged: acknowledgesLicenses) }
    externalReferences = c.vcs.map { [CDXExternalReference(url: publishableVCSURL($0.url))] }
    let revision = c.vcs?.revision.map { [CDXProperty(name: "martlet:vcs-revision", value: $0)] } ?? []
    let allProperties = (revision + extraProperties).sorted { ($0.name, $0.value) < ($1.name, $1.value) }
    properties = allProperties.isEmpty ? nil : allProperties
    components = children.isEmpty ? nil : children
  }
}

private struct CDXHash: Encodable {
  let alg: String
  let content: String
}

private struct CDXExternalReference: Encodable {
  let type = "vcs"
  let url: String
}

private struct CDXProperty: Encodable {
  let name: String
  let value: String
}

/// One item of a CycloneDX `licenses` array. The schema accepts either exactly one expression or any
/// number of named licenses, never a mix.
private enum CDXLicenseChoice: Encodable {
  case expression(String, concluded: Bool)
  case named(String, concluded: Bool)

  /// Without `acknowledged` (CycloneDX 1.5) no entry is marked concluded; the entries are the same.
  static func choices(_ info: LicenseInfo, acknowledged: Bool) -> [CDXLicenseChoice]? {
    let entries = [info.declared.map { ($0, false) }, info.concluded.map { ($0, acknowledged) }].compactMap { $0 }
    if entries.isEmpty { return nil }
    if let declared = info.declared, declared == info.concluded, isSPDXExpression(declared) {
      return [.expression(declared, concluded: acknowledged)]
    }
    if entries.count == 1, isSPDXExpression(entries[0].0) {
      return [.expression(entries[0].0, concluded: entries[0].1)]
    }
    return entries.map { .named($0.0, concluded: $0.1) }
  }

  private enum Keys: String, CodingKey { case expression, license, name, acknowledgement }

  func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: Keys.self)
    switch self {
    case .expression(let text, let concluded):
      try container.encode(text, forKey: .expression)
      if concluded { try container.encode("concluded", forKey: .acknowledgement) }
    case .named(let text, let concluded):
      var license = container.nestedContainer(keyedBy: Keys.self, forKey: .license)
      try license.encode(text, forKey: .name)
      if concluded { try license.encode("concluded", forKey: .acknowledgement) }
    }
  }
}

private struct CDXDependency: Encodable {
  let ref: String
  let dependsOn: [String]
}

private struct CDXComposition: Encodable {
  let aggregate: String
  let assemblies: [String]
  let dependencies: [String]

  /// The weakest completeness wins: unknown, then incomplete, then complete.
  init(project: ComponentID, completeness: [Completeness]) {
    aggregate =
      if completeness.contains(.unknown) { "unknown" }
      else if completeness.contains(where: { $0 != .complete }) { "incomplete" }
      else { "complete" }
    assemblies = [project.rawValue]
    dependencies = [project.rawValue]
  }
}
