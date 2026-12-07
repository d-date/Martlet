import Crypto
import Foundation
import MartletCrypto
import MartletModel

/// Writes a CycloneDX 1.6 CBOM from a document whose `crypto` inventory was populated by
/// `CryptoScanner`. Components are sorted and all arrays are deterministically ordered, so equal
/// input gives equal bytes.
public struct CBOMEncoder: Sendable {
  public init() {}

  public func encode(_ doc: SBOMDocument, _ meta: DocumentMetadata) throws -> Data {
    let crypto = doc.crypto ?? CryptoInventory()

    // --- Provider resolution ------------------------------------------------------------------
    // For each CryptoProvider, find every SBOM component whose unversioned purl matches and emit
    // one entry per match (sorted by component ID). When two Package.resolved pins share the same
    // unversioned purl (e.g., swift-crypto@3.0.0 and @3.1.0), both become provider components
    // with their own `provides` dependency — neither is dropped.
    var resolved: [String: CBOMProviderEntry] = [:]  // bomRef → entry

    for asset in crypto.assets.values {
      for p in asset.providers {
        for entry in resolveProviders(p, in: doc.inventory) {
          if resolved[entry.bomRef] == nil {
            resolved[entry.bomRef] = entry
          }
        }
      }
    }

    // Add unused known crypto libraries present in the SBOM.
    let usedPurls = Set(crypto.assets.values.flatMap { a in a.providers.compactMap(\.packageURL) })
    for comp in doc.inventory.components.values.sorted(by: { $0.id < $1.id }) {
      guard let purl = comp.purl else { continue }
      let stripped = purlWithoutVersion(purl)
      guard KnownCryptoPackages.all[stripped] != nil, !usedPurls.contains(stripped) else { continue }
      let bomRef = comp.id.rawValue
      if resolved[bomRef] == nil {
        resolved[bomRef] = CBOMProviderEntry(
          bomRef: bomRef, type: "library", name: comp.name, version: comp.version,
          purl: comp.purl?.description)
      }
    }

    // --- Asset → provider mapping (for dependencies) -----------------------------------------
    var providerToAssets: [String: [String]] = Dictionary(
      uniqueKeysWithValues: resolved.keys.map { ($0, [String]()) })
    for (assetID, asset) in crypto.assets {
      for p in asset.providers {
        for entry in resolveProviders(p, in: doc.inventory) {
          providerToAssets[entry.bomRef, default: []].append(assetID.rawValue)
        }
      }
    }

    // --- Components ---------------------------------------------------------------------------
    let assetComponents = crypto.assets.keys.sorted().map { id in
      makeAssetComponent(crypto.assets[id]!)
    }
    let providerComponents = resolved.keys.sorted().map { ref -> CBOMComponent in
      let e = resolved[ref]!
      return CBOMComponent(
        bomRef: e.bomRef, type: e.type, name: e.name, version: e.version,
        purl: e.purl, cryptoProperties: nil, evidence: nil)
    }

    // --- Dependencies -------------------------------------------------------------------------
    let dependencies = resolved.keys.sorted().map { ref in
      CBOMDependency(ref: ref, provides: (providerToAssets[ref] ?? []).sorted())
    }

    // --- Metadata root -----------------------------------------------------------------------
    let rootComponent = CBOMComponent(
      bomRef: doc.root.id.rawValue, type: doc.root.kind.rawValue, name: doc.root.name,
      version: doc.root.version, purl: doc.root.purl?.description,
      cryptoProperties: nil, evidence: nil)

    let bom = CBOMBOM(
      schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
      serialNumber: urnUUID(uuidV5(namespace: .martlet, name: cbomDigest(doc, meta: meta, resolved: resolved))),
      metadata: CBOMMetadata(
        timestamp: meta.timestamp,
        tools: CBOMTools(components: [CBOMTool(version: meta.toolVersion)]),
        component: rootComponent,
        properties: [CBOMProperty(name: "martlet:crypto:method", value: "static")]),
      components: assetComponents + providerComponents,
      dependencies: dependencies.isEmpty ? nil : dependencies)

    return try encodeJSON(bom)
  }

  // MARK: - Provider helpers

  /// A resolved provider entry for CBOM output.
  private struct CBOMProviderEntry {
    let bomRef: String
    let type: String
    let name: String
    let version: String?
    let purl: String?
  }

  /// Returns one entry for each SBOM component whose unversioned purl matches `p`, sorted by
  /// component ID. For a platform provider (no packageURL) returns a single framework entry.
  /// When no SBOM component matches a package provider, returns a single unversioned-purl entry.
  private func resolveProviders(_ p: CryptoProvider, in inventory: Inventory) -> [CBOMProviderEntry] {
    guard let purl = p.packageURL else {
      return [CBOMProviderEntry(bomRef: p.id, type: "framework", name: p.name, version: nil, purl: nil)]
    }
    let matches = inventory.components.values
      .filter { guard let cp = $0.purl else { return false }; return purlWithoutVersion(cp) == purl }
      .sorted { $0.id.rawValue < $1.id.rawValue }
    guard !matches.isEmpty else {
      let name = KnownCryptoPackages.all[purl] ?? p.name
      return [CBOMProviderEntry(bomRef: purl, type: "library", name: name, version: nil, purl: purl)]
    }
    return matches.map { comp in
      CBOMProviderEntry(
        bomRef: comp.id.rawValue, type: "library", name: comp.name,
        version: comp.version, purl: comp.purl?.description)
    }
  }

  /// The purl without version, qualifiers and subpath, as `CryptoProvider.packageURL` is spelled.
  private func purlWithoutVersion(_ p: PackageURL) -> String {
    PackageURL(type: p.type, namespace: p.namespace, name: p.name, version: nil).description
  }

  // MARK: - Asset component builder

  private func makeAssetComponent(_ asset: CryptoAsset) -> CBOMComponent {
    let cryptoProps: CBOMCryptoProperties
    switch asset.kind {
    case .algorithm(let props):
      let fns = asset.functions.map(\.rawValue).sorted()
      cryptoProps = CBOMCryptoProperties(
        assetType: asset.kind.assetType,
        oid: asset.oid,
        algorithmProperties: CBOMAlgorithmProperties(
          primitive: props.primitive.rawValue,
          parameterSetIdentifier: props.parameterSetIdentifier,
          curve: props.curve,
          mode: props.mode?.rawValue,
          padding: props.padding?.rawValue,
          executionEnvironment: props.executionEnvironment?.rawValue,
          cryptoFunctions: fns.isEmpty ? nil : fns,
          classicalSecurityLevel: props.classicalSecurityLevel,
          nistQuantumSecurityLevel: props.nistQuantumSecurityLevel),
        certificateProperties: nil,
        relatedCryptoMaterialProperties: nil,
        protocolProperties: nil)

    case .certificate(let props):
      cryptoProps = CBOMCryptoProperties(
        assetType: asset.kind.assetType,
        oid: asset.oid,
        algorithmProperties: nil,
        certificateProperties: CBOMCertificateProperties(
          subjectName: props.subjectName,
          issuerName: props.issuerName,
          notValidBefore: props.notValidBefore.map(encodedDate),
          notValidAfter: props.notValidAfter.map(encodedDate),
          signatureAlgorithmRef: props.signatureAlgorithm?.rawValue,
          subjectPublicKeyRef: props.subjectPublicKey?.rawValue,
          certificateFormat: props.format,
          certificateExtension: props.fileExtension),
        relatedCryptoMaterialProperties: nil,
        protocolProperties: nil)

    case .relatedMaterial(let props):
      cryptoProps = CBOMCryptoProperties(
        assetType: asset.kind.assetType,
        oid: asset.oid,
        algorithmProperties: nil,
        certificateProperties: nil,
        relatedCryptoMaterialProperties: CBOMRelatedMaterialProperties(
          type: props.type.rawValue,
          size: props.size,
          format: props.format,
          algorithmRef: props.algorithm?.rawValue),
        protocolProperties: nil)

    case .protocol(let props):
      cryptoProps = CBOMCryptoProperties(
        assetType: asset.kind.assetType,
        oid: asset.oid,
        algorithmProperties: nil,
        certificateProperties: nil,
        relatedCryptoMaterialProperties: nil,
        protocolProperties: CBOMProtocolProperties(type: props.type.rawValue, version: props.version))
    }

    let occurrences = asset.occurrences.sorted().map {
      CBOMOccurrence(location: $0.path.string, line: $0.line, symbol: $0.symbol)
    }
    return CBOMComponent(
      bomRef: asset.id.rawValue,
      type: "cryptographic-asset",
      name: asset.name,
      version: nil,
      purl: nil,
      cryptoProperties: cryptoProps,
      evidence: occurrences.isEmpty ? nil : CBOMEvidence(occurrences: occurrences))
  }

  // MARK: - Content digest (for serial number determinism)

  /// SHA-256 hex over a canonical, length-prefixed rendering of everything that reaches the
  /// encoded output: asset identity, all kind-specific properties, every occurrence, and every
  /// resolved provider entry (including unused known libraries). Mirrors the approach used by
  /// `contentDigest` in Determinism.swift for the SBOM serial number.
  private func cbomDigest(
    _ doc: SBOMDocument, meta: DocumentMetadata, resolved: [String: CBOMProviderEntry]
  ) -> String {
    func field(_ s: String?) -> String { s.map { "\($0.utf8.count):\($0)" } ?? "-" }
    func line(_ tag: String, _ fields: [String?]) -> String {
      ([tag] + fields.map(field)).joined(separator: " ")
    }
    var lines = [
      line("format", ["cbom"]),
      line("meta", [encodedDate(meta.timestamp), meta.toolVersion]),
      line("root", [
        doc.root.id.rawValue, doc.root.name, doc.root.version, doc.root.kind.rawValue,
        doc.root.purl?.description,
      ]),
    ]
    if let crypto = doc.crypto {
      for id in crypto.assets.keys.sorted() {
        let a = crypto.assets[id]!
        let fns = a.functions.map(\.rawValue).sorted()
        // Use resolved bomRefs (versioned purls after SBOM matching), not the unversioned provider IDs.
        let provRefs = a.providers.flatMap { p in
          resolveProviders(p, in: doc.inventory).map(\.bomRef)
        }.sorted()
        lines.append(
          line(
            "asset",
            [id.rawValue, a.name, a.oid, String(fns.count)] + fns.map(Optional.init)
              + [String(provRefs.count)] + provRefs.map(Optional.init)))
        // Kind-specific properties: absent from the old digest, present in the JSON output.
        switch a.kind {
        case .algorithm(let p):
          lines.append(line("algo", [
            p.primitive.rawValue, p.parameterSetIdentifier, p.curve,
            p.mode?.rawValue, p.padding?.rawValue, p.executionEnvironment?.rawValue,
            p.classicalSecurityLevel.map(String.init), p.nistQuantumSecurityLevel.map(String.init),
          ]))
        case .certificate(let p):
          lines.append(line("cert", [
            p.subjectName, p.issuerName,
            p.notValidBefore.map(encodedDate), p.notValidAfter.map(encodedDate),
            p.signatureAlgorithm?.rawValue, p.subjectPublicKey?.rawValue,
            p.format, p.fileExtension,
          ]))
        case .relatedMaterial(let p):
          lines.append(line("key", [p.type.rawValue, p.size.map(String.init), p.format, p.algorithm?.rawValue]))
        case .protocol(let p):
          lines.append(line("proto", [p.type.rawValue, p.version]))
        }
        // Occurrences: a shifted line number must change the serial.
        for occ in a.occurrences.sorted() {
          lines.append(line("occ", [occ.path.string, occ.line.map(String.init), occ.symbol]))
        }
      }
    }
    // All resolved provider entries, sorted — covers both used and unused known libraries, with or
    // without a crypto inventory.
    for bomRef in resolved.keys.sorted() {
      let e = resolved[bomRef]!
      lines.append(line("provider", [e.bomRef, e.type, e.name, e.version, e.purl]))
    }
    let digest = SHA256.hash(data: Data(lines.joined(separator: "\n").utf8))
    return digest.map { String(format: "%02x", $0) }.joined()
  }
}

// MARK: - Wire format (private to this file)

private struct CBOMBOM: Encodable {
  let schema: String
  let bomFormat = "CycloneDX"
  let specVersion = "1.6"
  let serialNumber: String
  let version = 1
  let metadata: CBOMMetadata
  let components: [CBOMComponent]
  let dependencies: [CBOMDependency]?

  enum CodingKeys: String, CodingKey {
    case schema = "$schema"
    case bomFormat, specVersion, serialNumber, version, metadata, components, dependencies
  }
}

private struct CBOMMetadata: Encodable {
  let timestamp: Date
  let tools: CBOMTools
  let component: CBOMComponent
  let properties: [CBOMProperty]
}

private struct CBOMTools: Encodable { let components: [CBOMTool] }

private struct CBOMTool: Encodable {
  let type = "application"
  let name = "martlet"
  let version: String
}

private struct CBOMProperty: Encodable {
  let name: String
  let value: String
}

private struct CBOMComponent: Encodable {
  let bomRef: String
  let type: String
  let name: String
  let version: String?
  let purl: String?
  let cryptoProperties: CBOMCryptoProperties?
  let evidence: CBOMEvidence?

  enum CodingKeys: String, CodingKey {
    case bomRef = "bom-ref"
    case type, name, version, purl, cryptoProperties, evidence
  }
}

private struct CBOMEvidence: Encodable {
  let occurrences: [CBOMOccurrence]
}

private struct CBOMOccurrence: Encodable {
  let location: String
  let line: Int?
  let symbol: String?
}

private struct CBOMCryptoProperties: Encodable {
  let assetType: String
  let oid: String?
  let algorithmProperties: CBOMAlgorithmProperties?
  let certificateProperties: CBOMCertificateProperties?
  let relatedCryptoMaterialProperties: CBOMRelatedMaterialProperties?
  let protocolProperties: CBOMProtocolProperties?
}

private struct CBOMAlgorithmProperties: Encodable {
  let primitive: String
  let parameterSetIdentifier: String?
  let curve: String?
  let mode: String?
  let padding: String?
  let executionEnvironment: String?
  let implementationPlatform = "generic"
  let cryptoFunctions: [String]?
  let classicalSecurityLevel: Int?
  let nistQuantumSecurityLevel: Int?
}

private struct CBOMCertificateProperties: Encodable {
  let subjectName: String?
  let issuerName: String?
  let notValidBefore: String?
  let notValidAfter: String?
  let signatureAlgorithmRef: String?
  let subjectPublicKeyRef: String?
  let certificateFormat: String
  let certificateExtension: String?
}

private struct CBOMRelatedMaterialProperties: Encodable {
  let type: String
  let size: Int?
  let format: String?
  let algorithmRef: String?
}

private struct CBOMProtocolProperties: Encodable {
  let type: String
  let version: String?
}

private struct CBOMDependency: Encodable {
  let ref: String
  let provides: [String]
}
