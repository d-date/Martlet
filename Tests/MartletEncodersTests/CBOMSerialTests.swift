import Foundation
import MartletCrypto
import MartletEncoders
import MartletModel
import Testing

private let meta = DocumentMetadata(timestamp: Date(timeIntervalSince1970: 0), toolVersion: "0.1.0")

private let root = Component(
  id: .local(RelativePath(".")), name: "App", version: "1.0.0", kind: .application)

private func serial(_ doc: SBOMDocument) throws -> String {
  let data = try CBOMEncoder().encode(doc, meta)
  let json = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
  return try #require(json["serialNumber"] as? String)
}

// Finding 10: the CBOM serial number must reflect every field that affects the encoded output,
// so that two documents with different content never share a serial.
@Suite struct CBOMSerialTests {
  // Changing the occurrence line in a source file shifts the asset evidence in the JSON.
  // The serial must track this.
  @Test func serialChangesWhenOccurrenceLineChanges() throws {
    func doc(line: Int) -> SBOMDocument {
      let asset = Algorithms.aes(bits: 256, mode: .gcm).asset(
        [.encrypt],
        at: CryptoOccurrence(path: RelativePath("Sources/App/main.swift"), line: line))
      var crypto = CryptoInventory()
      crypto.insert(asset)
      var inventory = Inventory()
      inventory.insert(root)
      return SBOMDocument(root: root, inventory: inventory, diagnostics: [], crypto: crypto)
    }
    #expect(try serial(doc(line: 10)) != serial(doc(line: 11)))
  }

  // The serial must distinguish documents that differ only in a certificate property,
  // even though the certificate ID (its SHA-256 fingerprint) is unchanged.
  @Test func serialChangesWhenCertificateSubjectNameChanges() throws {
    let fingerprint = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
    func doc(subject: String) -> SBOMDocument {
      let props = CertificateProperties(subjectName: subject)
      let asset = CryptoAsset(
        id: .certificate(sha256: fingerprint),
        name: "example.cer",
        kind: .certificate(props))
      var crypto = CryptoInventory()
      crypto.insert(asset)
      var inventory = Inventory()
      inventory.insert(root)
      return SBOMDocument(root: root, inventory: inventory, diagnostics: [], crypto: crypto)
    }
    #expect(try serial(doc(subject: "CN=A")) != serial(doc(subject: "CN=B")))
  }

  // When the SBOM pins a different version of the provider package, the serial must change:
  // the JSON's provider component carries the versioned purl.
  @Test func serialChangesWhenResolvedProviderVersionChanges() throws {
    func doc(version: String) -> SBOMDocument {
      let purl = PackageURL(
        type: .swift, namespace: "github.com/apple", name: "swift-crypto", version: version)
      var inventory = Inventory()
      inventory.insert(root)
      inventory.insert(Component(id: .purl(purl), purl: purl, name: "swift-crypto", version: version))
      let asset = Algorithms.aes(bits: 256, mode: .gcm).asset(
        [.encrypt],
        at: CryptoOccurrence(path: RelativePath("main.swift"), line: 1),
        provider: Providers.swiftCrypto)
      var crypto = CryptoInventory()
      crypto.insert(asset)
      return SBOMDocument(root: root, inventory: inventory, diagnostics: [], crypto: crypto)
    }
    #expect(try serial(doc(version: "3.0.0")) != serial(doc(version: "3.1.0")))
  }

  // An unused known crypto library (present in SBOM but not referenced by any asset) becomes a
  // provider component. Its version must affect the serial.
  @Test func serialChangesWhenUnusedLibraryVersionChanges() throws {
    func doc(version: String) -> SBOMDocument {
      let purl = PackageURL(
        type: .swift, namespace: "github.com/apple", name: "swift-crypto", version: version)
      var inventory = Inventory()
      inventory.insert(root)
      inventory.insert(Component(id: .purl(purl), purl: purl, name: "swift-crypto", version: version))
      // No crypto assets — swift-crypto is "unused" but known, so it still appears in the CBOM.
      return SBOMDocument(root: root, inventory: inventory, diagnostics: [], crypto: CryptoInventory())
    }
    #expect(try serial(doc(version: "3.0.0")) != serial(doc(version: "3.1.0")))
  }
}

@Suite struct CBOMSerialRootAndProviderTests {
  @Test func serialChangesWhenRootPurlChanges() throws {
    func doc(purl: PackageURL?) -> SBOMDocument {
      let r = Component(
        id: .local(RelativePath(".")), purl: purl, name: "App", version: "1.0.0", kind: .application)
      var inventory = Inventory()
      inventory.insert(r)
      return SBOMDocument(root: r, inventory: inventory, diagnostics: [], crypto: CryptoInventory())
    }
    let a = PackageURL(type: .swift, namespace: "github.com/x", name: "app", version: "1")
    #expect(try serial(doc(purl: nil)) != serial(doc(purl: a)))
  }

  @Test func serialChangesWhenRootKindChanges() throws {
    func doc(kind: ComponentKind) -> SBOMDocument {
      let r = Component(id: .local(RelativePath(".")), name: "App", version: "1.0.0", kind: kind)
      var inventory = Inventory()
      inventory.insert(r)
      return SBOMDocument(root: r, inventory: inventory, diagnostics: [], crypto: CryptoInventory())
    }
    #expect(try serial(doc(kind: .application)) != serial(doc(kind: .library)))
  }

  // With no crypto inventory at all, a pinned provider version still reaches the output.
  @Test func serialChangesWithProviderVersionWhenCryptoIsNil() throws {
    func doc(version: String) -> SBOMDocument {
      let purl = PackageURL(
        type: .swift, namespace: "github.com/apple", name: "swift-crypto", version: version)
      var inventory = Inventory()
      inventory.insert(root)
      inventory.insert(Component(id: .purl(purl), purl: purl, name: "swift-crypto", version: version))
      return SBOMDocument(root: root, inventory: inventory, diagnostics: [], crypto: nil)
    }
    #expect(try serial(doc(version: "3.0.0")) != serial(doc(version: "3.1.0")))
  }
}
