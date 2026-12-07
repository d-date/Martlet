import Foundation
import MartletCrypto
import MartletEncoders
import MartletModel
import Testing

private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")

// MARK: - Helpers

private func makeDocument() -> SBOMDocument {
  // Root
  let rootPurl = PackageURL.swift(gitURL: "https://github.com/example/app", version: "1.0.0")
  let rootID = rootPurl.map { ComponentID.purl($0) } ?? ComponentID.local(RelativePath("."))
  let root = Component(id: rootID, name: "App", version: "1.0.0", kind: .application)

  // SBOM inventory: swift-crypto@3.0.0 and swift-certificates@1.0.0
  let swiftCryptoPurl = PackageURL(
    type: .swift, namespace: "github.com/apple", name: "swift-crypto", version: "3.0.0")
  let swiftCertsIDPurl = PackageURL(
    type: .swift, namespace: "github.com/apple", name: "swift-certificates", version: "1.0.0")
  let swiftCryptoComp = Component(
    id: .purl(swiftCryptoPurl), purl: swiftCryptoPurl, name: "swift-crypto", version: "3.0.0")
  let swiftCertsComp = Component(
    id: .purl(swiftCertsIDPurl), purl: swiftCertsIDPurl, name: "swift-certificates", version: "1.0.0")
  var inventory = Inventory()
  inventory.insert(root)
  inventory.insert(swiftCryptoComp)
  inventory.insert(swiftCertsComp)

  // CryptoInventory
  let aesgcm = Algorithms.aes(bits: 256, mode: .gcm)
  let aesAsset = aesgcm.asset(
    [.encrypt],
    at: CryptoOccurrence(path: RelativePath("Sources/App/Crypto.swift"), line: 42, symbol: "AES.GCM.seal"),
    provider: Providers.swiftCrypto)

  let ed25519 = Algorithms.eddsa(curve: .ed25519)
  let edAsset = ed25519.asset([], at: CryptoOccurrence(path: RelativePath("Sources/App/Keys.swift")), provider: Providers.cryptoKit)

  let certProps = CertificateProperties(
    signatureAlgorithm: .algorithm("AES-256-GCM"),
    subjectPublicKey: .algorithm("Ed25519"))
  let certAsset = CryptoAsset(
    id: .certificate(sha256: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
    name: "example.cer",
    kind: .certificate(certProps))

  let keyProps = RelatedMaterialProperties(type: .privateKey, algorithm: .algorithm("Ed25519"))
  let keyAsset = CryptoAsset(
    id: .relatedMaterial("ed25519-private-key"),
    name: "private.key",
    kind: .relatedMaterial(keyProps))

  let joseProvider = CryptoProvider.package(name: "jose", purl: "pkg:npm/jose")
  let (tlsID, tlsName, tlsKind) = Protocols.tls(version: "1.3")
  let tlsAsset = CryptoAsset(
    id: tlsID, name: tlsName, kind: tlsKind, providers: [joseProvider])

  var crypto = CryptoInventory()
  crypto.insert(aesAsset)
  crypto.insert(edAsset)
  crypto.insert(certAsset)
  crypto.insert(keyAsset)
  crypto.insert(tlsAsset)

  return SBOMDocument(root: root, inventory: inventory, diagnostics: [], crypto: crypto)
}

private func encoded(_ doc: SBOMDocument) throws -> [String: Any] {
  let data = try CBOMEncoder().encode(doc, meta)
  return try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
}

// MARK: - Tests

@Suite struct CBOMEncoderTests {
  @Test func bomFormat() throws {
    let json = try encoded(makeDocument())
    #expect(json["bomFormat"] as? String == "CycloneDX")
    #expect(json["specVersion"] as? String == "1.6")
  }

  @Test func fiveCryptoAssets() throws {
    let json = try encoded(makeDocument())
    let components = json["components"] as? [[String: Any]] ?? []
    let cryptoAssets = components.filter { $0["type"] as? String == "cryptographic-asset" }
    #expect(cryptoAssets.count == 5)
  }

  @Test func aesGcmComponent() throws {
    let json = try encoded(makeDocument())
    let components = json["components"] as? [[String: Any]] ?? []
    let aes = try #require(components.first { $0["bom-ref"] as? String == "crypto:algorithm:AES-256-GCM" })
    #expect(aes["type"] as? String == "cryptographic-asset")
    let cp = try #require(aes["cryptoProperties"] as? [String: Any])
    #expect(cp["assetType"] as? String == "algorithm")
    let ap = try #require(cp["algorithmProperties"] as? [String: Any])
    #expect(ap["primitive"] as? String == "ae")
    let ev = try #require(aes["evidence"] as? [String: Any])
    let occ = try #require((ev["occurrences"] as? [[String: Any]])?.first)
    #expect(occ["line"] as? Int == 42)
  }

  @Test func certificateRefs() throws {
    let json = try encoded(makeDocument())
    let components = json["components"] as? [[String: Any]] ?? []
    let cert = try #require(components.first {
      let cp = $0["cryptoProperties"] as? [String: Any]
      return cp?["assetType"] as? String == "certificate"
    })
    let cp = try #require(cert["cryptoProperties"] as? [String: Any])
    let certProps = try #require(cp["certificateProperties"] as? [String: Any])
    #expect(certProps["signatureAlgorithmRef"] as? String == "crypto:algorithm:AES-256-GCM")
    #expect(certProps["subjectPublicKeyRef"] as? String == "crypto:algorithm:Ed25519")
  }

  @Test func swiftCryptoProviderMatchesSBOM() throws {
    let json = try encoded(makeDocument())
    let components = json["components"] as? [[String: Any]] ?? []
    // swift-crypto provider should be bom-ref = versioned purl (from SBOM)
    let swiftCryptoBomRef = "pkg:swift/github.com/apple/swift-crypto@3.0.0"
    let comp = try #require(components.first { $0["bom-ref"] as? String == swiftCryptoBomRef })
    #expect(comp["type"] as? String == "library")
  }

  @Test func joseProviderUnversioned() throws {
    let json = try encoded(makeDocument())
    let components = json["components"] as? [[String: Any]] ?? []
    let jose = try #require(components.first { $0["bom-ref"] as? String == "pkg:npm/jose" })
    #expect(jose["type"] as? String == "library")
    #expect(jose["version"] == nil)
  }

  @Test func cryptoKitIsFramework() throws {
    let json = try encoded(makeDocument())
    let components = json["components"] as? [[String: Any]] ?? []
    let ck = try #require(components.first { $0["bom-ref"] as? String == "martlet:platform:CryptoKit" })
    #expect(ck["type"] as? String == "framework")
  }

  @Test func swiftCryptoDependency() throws {
    let json = try encoded(makeDocument())
    let deps = json["dependencies"] as? [[String: Any]] ?? []
    let swiftCryptoBomRef = "pkg:swift/github.com/apple/swift-crypto@3.0.0"
    let dep = try #require(deps.first { $0["ref"] as? String == swiftCryptoBomRef })
    let provides = try #require(dep["provides"] as? [String])
    #expect(provides.contains("crypto:algorithm:AES-256-GCM"))
  }

  @Test func unusedSwiftCertificatesIncluded() throws {
    let json = try encoded(makeDocument())
    let components = json["components"] as? [[String: Any]] ?? []
    let certs = components.first { $0["bom-ref"] as? String == "pkg:swift/github.com/apple/swift-certificates@1.0.0" }
    #expect(certs != nil)
  }

  @Test func metaProperty() throws {
    let json = try encoded(makeDocument())
    let meta = try #require(json["metadata"] as? [String: Any])
    let props = try #require(meta["properties"] as? [[String: Any]])
    let method = try #require(props.first { $0["name"] as? String == "martlet:crypto:method" })
    #expect(method["value"] as? String == "static")
  }

  @Test func deterministic() throws {
    let doc = makeDocument()
    let d1 = try CBOMEncoder().encode(doc, meta)
    let d2 = try CBOMEncoder().encode(doc, meta)
    #expect(d1 == d2)
  }
}
