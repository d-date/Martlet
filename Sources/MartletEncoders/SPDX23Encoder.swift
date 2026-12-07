import Foundation
import MartletModel

/// Writes an `SBOMDocument` as SPDX 2.3 JSON. Packages, relationships and extracted licenses are
/// sorted, so equal input gives equal bytes.
public struct SPDX23Encoder: Sendable {
  public init() {}

  public func encode(_ doc: SBOMDocument, _ meta: DocumentMetadata) throws -> Data {
    let inventory = doc.inventory
    var components = inventory.components
    components[doc.root.id] = doc.root
    let ids = spdxIdentifiers(prefix: "SPDXRef-", for: components.keys.map(\.rawValue))
    func ref(_ id: ComponentID) -> String {
      // Edges and sections only name components in the inventory; DocumentAssembler guarantees it.
      guard let spdxID = ids[id.rawValue] else { preconditionFailure("No package for \(id.rawValue)") }
      return spdxID
    }

    // License text that is not a usable expression becomes a LicenseRef carrying the original text.
    let licenseTexts = components.values.flatMap { [$0.license?.declared, $0.license?.concluded] }.compactMap { $0 }
    let extractedTexts = Set(licenseTexts).filter(needsLicenseRef)
    let licenseRefs = spdxIdentifiers(prefix: "LicenseRef-", for: Array(extractedTexts))
    func license(_ text: String?) -> String {
      guard let text, !isBlank(text) else { return "NOASSERTION" }
      return licenseRefs[text] ?? text
    }
    let packages = components.values.map { c in
      SPDXPackage(c, spdxID: ref(c.id), declared: license(c.license?.declared), concluded: license(c.license?.concluded))
    }

    var relationships = [SPDXRelationship(element: "SPDXRef-DOCUMENT", type: "DESCRIBES", related: ref(doc.root.id))]
    for (from, tos) in inventory.edges {
      relationships += tos.map { SPDXRelationship(element: ref(from), type: "DEPENDS_ON", related: ref($0)) }
    }
    for c in components.values {
      if let parent = c.parent, components[parent] != nil {
        relationships.append(SPDXRelationship(element: ref(parent), type: "CONTAINS", related: ref(c.id)))
      }
    }
    // A project whose graph is not known to be complete may depend on more than is listed.
    for (project, sections) in sectionsByProject(inventory) {
      let gaps = sections.filter { $0.completeness != .complete }
        .map { "\($0.ecosystem.rawValue): \(describe($0.completeness))" }.sorted()
      if gaps.isEmpty { continue }
      relationships.append(
        SPDXRelationship(
          element: ref(project), type: "DEPENDS_ON", related: "NOASSERTION", comment: gaps.joined(separator: "; ")))
    }

    let uuid = uuidV5(namespace: .martlet, name: contentDigest(doc, format: "spdx-2.3", meta: meta)).uuidString.lowercased()
    let spdx = SPDXDocument(
      name: doc.root.name,
      documentNamespace: "https://github.com/d-date/swift-sbom/spdxdocs/\(urlSafe(doc.root.name))-\(uuid)",
      creationInfo: SPDXCreationInfo(created: meta.timestamp, creators: ["Tool: martlet-\(meta.toolVersion)"]),
      packages: packages.sorted { $0.SPDXID < $1.SPDXID },
      relationships: relationships.sorted {
        ($0.spdxElementId, $0.relationshipType, $0.relatedSpdxElement)
          < ($1.spdxElementId, $1.relationshipType, $1.relatedSpdxElement)
      },
      hasExtractedLicensingInfos: extractedTexts.isEmpty
        ? nil
        : extractedTexts.map { SPDXExtractedLicense(licenseId: licenseRefs[$0]!, extractedText: $0, name: $0) }
          .sorted { $0.licenseId < $1.licenseId })
    return try encodeJSON(spdx)
  }
}

// MARK: - Wire format (the subset of the SPDX 2.3 schema Martlet writes)

private struct SPDXDocument: Encodable {
  let spdxVersion = "SPDX-2.3"
  let dataLicense = "CC0-1.0"
  let SPDXID = "SPDXRef-DOCUMENT"
  let name: String
  let documentNamespace: String
  let creationInfo: SPDXCreationInfo
  let packages: [SPDXPackage]
  let relationships: [SPDXRelationship]
  let hasExtractedLicensingInfos: [SPDXExtractedLicense]?
}

private struct SPDXCreationInfo: Encodable {
  let created: Date
  let creators: [String]
}

private struct SPDXPackage: Encodable {
  let name: String
  let SPDXID: String
  let versionInfo: String?
  let downloadLocation: String
  let filesAnalyzed = false
  let licenseConcluded: String
  let licenseDeclared: String
  let copyrightText = "NOASSERTION"
  let supplier = "NOASSERTION"
  let checksums: [SPDXChecksum]?
  let externalRefs: [SPDXExternalRef]?
  let primaryPackagePurpose: String

  init(_ c: Component, spdxID: String, declared: String, concluded: String) {
    name = c.name
    SPDXID = spdxID
    versionInfo = c.version
    downloadLocation = gitDownloadLocation(c.vcs) ?? "NOASSERTION"
    licenseConcluded = concluded
    licenseDeclared = declared
    checksums = c.hashes.isEmpty ? nil : c.hashes.sorted().map(SPDXChecksum.init)
    externalRefs = c.purl.map { [SPDXExternalRef(referenceLocator: $0.description)] }
    primaryPackagePurpose = c.kind.rawValue.uppercased()
  }
}

private struct SPDXChecksum: Encodable {
  let algorithm: String
  let checksumValue: String

  init(_ hash: Hash) {
    algorithm =
      switch hash.algorithm {
      case .sha1: "SHA1"
      case .sha256: "SHA256"
      case .sha512: "SHA512"
      }
    checksumValue = hash.hex
  }
}

private struct SPDXExternalRef: Encodable {
  let referenceCategory = "PACKAGE-MANAGER"
  let referenceType = "purl"
  let referenceLocator: String
}

private struct SPDXRelationship: Encodable {
  let spdxElementId: String
  let relationshipType: String
  let relatedSpdxElement: String
  let comment: String?

  init(element: String, type: String, related: String, comment: String? = nil) {
    spdxElementId = element
    relationshipType = type
    relatedSpdxElement = related
    self.comment = comment
  }
}

private struct SPDXExtractedLicense: Encodable {
  let licenseId: String
  let extractedText: String
  let name: String
}
