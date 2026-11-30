import Crypto
import Foundation
import MartletLicenses
import MartletModel

/// Writes an `SBOMDocument` as SPDX 3.0.1 JSON-LD (core, simpleLicensing and software profiles). The
/// graph is sorted by element ID, so equal input gives equal bytes.
///
/// An unknown license has no relationship: in SPDX 3 leaving it out is the NOASSERTION. A project's
/// `dependsOn` carries how complete its graph is, and a project whose graph is not complete but lists
/// no dependency points at `NoAssertionElement`.
public struct SPDX3Encoder: Sendable {
  public init() {}

  static let noAssertionElement = "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement"

  public func encode(_ doc: SBOMDocument, _ meta: DocumentMetadata) throws -> Data {
    let inventory = doc.inventory
    var components = inventory.components
    components[doc.root.id] = doc.root

    let uuid = uuidV5(namespace: .martlet, name: contentDigest(doc, format: "spdx-3.0.1", meta: meta))
      .uuidString.lowercased()
    let ns = "https://github.com/d-date/swift-sbom/spdxdocs/\(urlSafe(doc.root.name))-\(uuid)"
    func iri(_ local: String) -> String { ns + "#" + local }

    let packageIDs = spdxIdentifiers(prefix: "SPDXRef-", for: components.keys.map(\.rawValue))
    func ref(_ id: ComponentID) -> String {
      // Edges and sections only name components in the inventory; DocumentAssembler guarantees it.
      guard let local = packageIDs[id.rawValue] else { preconditionFailure("No package for \(id.rawValue)") }
      return iri(local)
    }

    var elements: [SPDX3Element] = []
    let agent = iri("SoftwareAgent-martlet")
    let tool = iri("Tool-martlet")
    elements.append(.named(type: "SoftwareAgent", id: agent, name: "martlet"))
    elements.append(.named(type: "Tool", id: tool, name: "martlet-\(meta.toolVersion)"))

    // Each distinct license string becomes one expression element that every package shares. Text that
    // is not a usable expression is kept as SimpleLicensingText behind a `LicenseRef-` expression.
    let licenseTexts = Set(
      components.values.flatMap { [$0.license?.declared, $0.license?.concluded] }.compactMap { $0 }.filter {
        !isBlank($0)
      })
    let textRefs = spdxIdentifiers(prefix: "LicenseRef-", for: licenseTexts.filter(needsLicenseRef).sorted())
    func expression(_ text: String) -> String { textRefs[text] ?? text }
    let expressionIDs = spdxIdentifiers(prefix: "LicenseExpression-", for: licenseTexts.map(expression))
    for text in licenseTexts {
      let expressionText = expression(text)
      var customIDs: [SPDX3DictionaryEntry]? = nil
      if let licenseRef = textRefs[text] {
        elements.append(.licenseText(id: iri(licenseRef), text: text))
        customIDs = [SPDX3DictionaryEntry(key: licenseRef, value: iri(licenseRef))]
      }
      elements.append(
        .licenseExpression(
          id: iri(expressionIDs[expressionText]!), expression: expressionText,
          listVersion: customIDs == nil ? spdxLicenseListVersion : nil, customIDs: customIDs))
    }

    var relationships: [SPDX3Relationship] = []
    func relate(_ from: String, _ type: String, _ to: [String], completeness: String? = nil, comment: String? = nil) {
      relationships.append(
        SPDX3Relationship(from: from, type: type, to: to.sorted(), completeness: completeness, comment: comment))
    }

    for c in components.values {
      elements.append(.package(c, id: ref(c.id)))
      for (type, text) in [("hasDeclaredLicense", c.license?.declared), ("hasConcludedLicense", c.license?.concluded)] {
        guard let text, !isBlank(text) else { continue }
        relate(ref(c.id), type, [iri(expressionIDs[expression(text)]!)])
      }
    }

    // A project's sections decide its completeness; the weakest wins, as in CycloneDX compositions.
    let projects = sectionsByProject(inventory)
    for from in Set(inventory.edges.keys).union(projects.keys) {
      let to = inventory.edges[from, default: []].map(ref)
      guard let sections = projects[from] else {
        if !to.isEmpty { relate(ref(from), "dependsOn", to) }
        continue
      }
      let gaps = sections.filter { $0.completeness != .complete }
        .map { "\($0.ecosystem.rawValue): \(describe($0.completeness))" }.sorted()
      let completeness =
        if sections.contains(where: { $0.completeness == .unknown }) { "noAssertion" }
        else if !gaps.isEmpty { "incomplete" }
        else { "complete" }
      if to.isEmpty && gaps.isEmpty { continue }
      relate(
        ref(from), "dependsOn", to.isEmpty ? [Self.noAssertionElement] : to, completeness: completeness,
        comment: gaps.isEmpty ? nil : gaps.joined(separator: "; "))
    }

    let children = Dictionary(grouping: components.values.filter { $0.parent.map { components[$0] != nil } ?? false }) {
      $0.parent!
    }
    for (parent, products) in children {
      relate(ref(parent), "contains", products.map { ref($0.id) })
    }

    // A relationship's ID comes from what it says, using local names so it does not depend on the
    // namespace.
    func local(_ id: String) -> String { id.hasPrefix(ns + "#") ? String(id.dropFirst(ns.count + 1)) : id }
    for r in relationships {
      let content = ([local(r.from), r.type] + r.to.map(local)).joined(separator: "\n")
      let digest = SHA256.hash(data: Data(content.utf8)).prefix(8).map { String(format: "%02x", $0) }.joined()
      elements.append(.relationship(r, id: iri("Relationship-" + digest)))
    }

    let documentID = iri("SPDXRef-DOCUMENT")
    elements.append(
      .document(
        id: documentID, name: doc.root.name, root: ref(doc.root.id), elements: elements.map(\.id).sorted()))

    let creationInfo = SPDX3CreationInfo(created: meta.timestamp, createdBy: [agent], createdUsing: [tool])
    let graph = [SPDX3Node.creationInfo(creationInfo)] + elements.map(SPDX3Node.element)
    return try encodeJSON(SPDX3Document(graph: graph.sorted { $0.sortKey < $1.sortKey }))
  }
}

// MARK: - Wire format (the subset of SPDX 3.0.1 JSON-LD Martlet writes)

private let creationInfoID = "_:creationinfo"

private struct SPDX3Document: Encodable {
  let graph: [SPDX3Node]

  enum CodingKeys: String, CodingKey {
    case context = "@context"
    case graph = "@graph"
  }

  func encode(to encoder: any Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)
    try container.encode("https://spdx.org/rdf/3.0.1/spdx-context.jsonld", forKey: .context)
    try container.encode(graph, forKey: .graph)
  }
}

private enum SPDX3Node: Encodable {
  case creationInfo(SPDX3CreationInfo)
  case element(SPDX3Element)

  var sortKey: String {
    switch self {
    case .creationInfo: creationInfoID
    case .element(let e): e.id
    }
  }

  func encode(to encoder: any Encoder) throws {
    switch self {
    case .creationInfo(let info): try info.encode(to: encoder)
    case .element(let element): try element.encode(to: encoder)
    }
  }
}

private struct SPDX3CreationInfo: Encodable {
  let type = "CreationInfo"
  let id = creationInfoID
  let specVersion = "3.0.1"
  let created: Date
  let createdBy: [String]
  let createdUsing: [String]

  enum CodingKeys: String, CodingKey {
    case type, specVersion, created, createdBy, createdUsing
    case id = "@id"
  }
}

private struct SPDX3Relationship {
  let from: String
  let type: String
  let to: [String]
  let completeness: String?
  let comment: String?
}

private struct SPDX3DictionaryEntry: Encodable {
  let type = "DictionaryEntry"
  let key: String
  let value: String
}

private struct SPDX3Hash: Encodable {
  let type = "Hash"
  let algorithm: String
  let hashValue: String

  init(_ hash: Hash) {
    algorithm =
      switch hash.algorithm {
      case .sha1: "sha1"
      case .sha256: "sha256"
      case .sha512: "sha512"
      }
    hashValue = hash.hex
  }
}

/// One element of the graph. Every element shares the document's one CreationInfo.
private enum SPDX3Element: Encodable {
  case named(type: String, id: String, name: String)
  case package(Component, id: String)
  case licenseExpression(id: String, expression: String, listVersion: String?, customIDs: [SPDX3DictionaryEntry]?)
  case licenseText(id: String, text: String)
  case relationship(SPDX3Relationship, id: String)
  case document(id: String, name: String, root: String, elements: [String])

  var id: String {
    switch self {
    case .named(_, let id, _), .package(_, let id), .licenseExpression(let id, _, _, _), .licenseText(let id, _),
      .relationship(_, let id), .document(let id, _, _, _):
      id
    }
  }

  private enum Keys: String, CodingKey {
    case type, spdxId, creationInfo, name, comment
    case software_packageVersion, software_packageUrl, software_downloadLocation, software_primaryPurpose
    case verifiedUsing
    case simplelicensing_licenseExpression, simplelicensing_licenseListVersion, simplelicensing_customIdToUri
    case simplelicensing_licenseText
    case from, relationshipType, to, completeness
    case dataLicense, profileConformance, rootElement, element
  }

  func encode(to encoder: any Encoder) throws {
    var c = encoder.container(keyedBy: Keys.self)
    try c.encode(id, forKey: .spdxId)
    try c.encode(creationInfoID, forKey: .creationInfo)
    switch self {
    case .named(let type, _, let name):
      try c.encode(type, forKey: .type)
      try c.encode(name, forKey: .name)
    case .package(let component, _):
      try c.encode("software_Package", forKey: .type)
      try c.encode(component.name, forKey: .name)
      try c.encodeIfPresent(component.version, forKey: .software_packageVersion)
      try c.encodeIfPresent(component.purl?.description, forKey: .software_packageUrl)
      try c.encodeIfPresent(gitDownloadLocation(component.vcs), forKey: .software_downloadLocation)
      try c.encode(component.kind.rawValue, forKey: .software_primaryPurpose)
      if !component.hashes.isEmpty {
        try c.encode(component.hashes.sorted().map(SPDX3Hash.init), forKey: .verifiedUsing)
      }
    case .licenseExpression(_, let expression, let listVersion, let customIDs):
      try c.encode("simplelicensing_LicenseExpression", forKey: .type)
      try c.encode(expression, forKey: .simplelicensing_licenseExpression)
      try c.encodeIfPresent(listVersion, forKey: .simplelicensing_licenseListVersion)
      try c.encodeIfPresent(customIDs, forKey: .simplelicensing_customIdToUri)
    case .licenseText(_, let text):
      try c.encode("simplelicensing_SimpleLicensingText", forKey: .type)
      try c.encode(text, forKey: .simplelicensing_licenseText)
    case .relationship(let r, _):
      try c.encode("Relationship", forKey: .type)
      try c.encode(r.from, forKey: .from)
      try c.encode(r.type, forKey: .relationshipType)
      try c.encode(r.to, forKey: .to)
      try c.encodeIfPresent(r.completeness, forKey: .completeness)
      try c.encodeIfPresent(r.comment, forKey: .comment)
    case .document(_, let name, let root, let elements):
      try c.encode("SpdxDocument", forKey: .type)
      try c.encode(name, forKey: .name)
      try c.encode("https://spdx.org/licenses/CC0-1.0", forKey: .dataLicense)
      try c.encode(["core", "simpleLicensing", "software"], forKey: .profileConformance)
      try c.encode([root], forKey: .rootElement)
      try c.encode(elements, forKey: .element)
    }
  }
}
