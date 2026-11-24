import Foundation
import MartletModel

public enum CycloneDXVersion: String, Sendable {
  case v1_6 = "1.6"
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
    let sectionsByProject = Dictionary(grouping: inventory.sections) { ComponentID.local($0.project) }
    func convert(_ c: Component) -> CDXComponent {
      let completeness = sectionsByProject[c.id, default: []].map {
        CDXProperty(name: "martlet:completeness:\($0.ecosystem.rawValue)", value: Self.describe($0.completeness))
      }
      return CDXComponent(
        c, isFirstParty: c.id == doc.root.id || c.id.rawValue.hasPrefix("file:"), extraProperties: completeness,
        children: children[c.id, default: []].sorted { $0.id < $1.id }.map(convert))
    }

    let dependencies = inventory.edges.keys.sorted().compactMap { from -> CDXDependency? in
      let to = inventory.edges[from]!
      return to.isEmpty ? nil : CDXDependency(ref: from.rawValue, dependsOn: to.sorted().map(\.rawValue))
    }
    let compositions = sectionsByProject.keys.sorted().map { project in
      CDXComposition(project: project, completeness: sectionsByProject[project]!.map(\.completeness))
    }

    let bom = CDXBOM(
      schema: "http://cyclonedx.org/schema/bom-\(version.rawValue).schema.json",
      specVersion: version.rawValue,
      serialNumber: urnUUID(
        uuidV5(namespace: .martlet, name: contentDigest(doc, format: "cyclonedx-\(version.rawValue)"))),
      metadata: CDXMetadata(
        timestamp: meta.timestamp,
        tools: CDXTools(components: [CDXTool(version: meta.toolVersion)]),
        component: convert(doc.root)),
      components: topLevel.sorted { $0.id < $1.id }.map(convert),
      dependencies: dependencies,
      compositions: compositions)
    return try encodeJSON(bom)
  }

  private static func describe(_ completeness: Completeness) -> String {
    switch completeness {
    case .complete: "complete"
    case .incomplete(let reason): "incomplete: \(reason)"
    case .unknown: "unknown"
    }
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

  init(_ c: Component, isFirstParty: Bool, extraProperties: [CDXProperty], children: [CDXComponent]) {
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
    licenses = c.license.flatMap(CDXLicenseChoice.choices)
    externalReferences = c.vcs.map { [CDXExternalReference(url: Self.iriReference($0.url))] }
    let revision = c.vcs?.revision.map { [CDXProperty(name: "martlet:vcs-revision", value: $0)] } ?? []
    let allProperties = (revision + extraProperties).sorted { ($0.name, $0.value) < ($1.name, $1.value) }
    properties = allProperties.isEmpty ? nil : allProperties
    components = children.isEmpty ? nil : children
  }

  /// `[user@]host:path` (scp-style git) is not an IRI reference; `ssh://[user@]host/path` names the same remote.
  static func iriReference(_ url: String) -> String {
    guard !url.contains("://"), let colon = url.firstIndex(of: ":"),
      !url[..<colon].contains("/"), !url[..<colon].isEmpty
    else { return url }
    let path = url[url.index(after: colon)...].drop { $0 == "/" }
    return "ssh://\(url[..<colon])/\(path)"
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

  static func choices(_ info: LicenseInfo) -> [CDXLicenseChoice]? {
    let entries = [info.declared.map { ($0, false) }, info.concluded.map { ($0, true) }].compactMap { $0 }
    if entries.isEmpty { return nil }
    if let declared = info.declared, declared == info.concluded, isSPDXExpression(declared) {
      return [.expression(declared, concluded: true)]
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

// MARK: - SPDX expression check

/// Grammar check for an SPDX license expression: `expr := term ((AND | OR) term)*`,
/// `term := "(" expr ")" | id (WITH id)?`. Ids are `[A-Za-z0-9.+-]+` and the operators are
/// case-sensitive, so free text such as "SEE LICENSE IN LICENSE" is rejected.
///
/// Without the SPDX license list, well-formed ids that are known not to be SPDX licenses are rejected
/// by name (case-insensitive).
func isSPDXExpression(_ text: String) -> Bool {
  var tokens: [Substring] = []
  for word in text.split(separator: " ") {
    var current = word[...]
    while let first = current.first, first == "(" {
      tokens.append("(")
      current = current.dropFirst()
    }
    var closing = 0
    while current.last == ")" {
      closing += 1
      current = current.dropLast()
    }
    if !current.isEmpty { tokens.append(current) }
    tokens += Array(repeating: ")", count: closing)
  }

  let operators: Set<Substring> = ["AND", "OR", "WITH"]
  func isID(_ t: Substring) -> Bool {
    !operators.contains(t) && !nonSPDXIdentifiers.contains(t.uppercased())
      && t.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "." || $0 == "+" || $0 == "-") }
  }

  var index = 0
  func next() -> Substring? { index < tokens.count ? tokens[index] : nil }
  func term() -> Bool {
    if next() == "(" {
      index += 1
      guard expression(), next() == ")" else { return false }
      index += 1
      return true
    }
    guard let id = next(), isID(id) else { return false }
    index += 1
    if next() == "WITH" {
      index += 1
      guard let exception = next(), isID(exception) else { return false }
      index += 1
    }
    return true
  }
  func expression() -> Bool {
    guard term() else { return false }
    while next() == "AND" || next() == "OR" {
      index += 1
      guard term() else { return false }
    }
    return true
  }
  return expression() && index == tokens.count
}

/// Common license strings that look like ids but are not on the SPDX License List.
private let nonSPDXIdentifiers: Set<String> = [
  "UNLICENSED", "UNKNOWN", "NONE", "NOASSERTION", "BSD", "GPL", "LGPL", "AGPL", "PUBLIC-DOMAIN", "PUBLICDOMAIN",
]
