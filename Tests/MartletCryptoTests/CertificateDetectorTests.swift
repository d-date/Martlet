import Foundation
import MartletCatalogers
import MartletCrypto
import MartletModel
import Testing

// Fixtures are at Tests/Fixtures/crypto/certificates/ relative to the Tests/ directory.
private let fixturesDir = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()      // Tests/MartletCryptoTests/
    .deletingLastPathComponent()      // Tests/
    .appendingPathComponent("Fixtures/crypto/certificates")

private func fixture(_ name: String) -> InputFile {
    let url = fixturesDir.appendingPathComponent(name)
    let data = (try? Data(contentsOf: url)) ?? Data()
    return InputFile(path: RelativePath(name), data: data)
}

private let detector = CertificateDetector()

// Private keys are synthesized here rather than committed, so the repository holds no key material
// for secret scanners to flag. The detector reads only the PEM label and the PKCS#1 modulus.
private func pem(_ label: String, _ der: [UInt8]) -> Data {
    let dashes = "-----"
    let body = Data(der).base64EncodedString(options: .lineLength64Characters)
    return Data("\(dashes)BEGIN \(label)\(dashes)\n\(body)\n\(dashes)END \(label)\(dashes)\n".utf8)
}

/// A PKCS#1 RSAPrivateKey shell with a 2048-bit modulus: SEQUENCE { 0, n, e }. Not a usable key.
private func fakePKCS1RSAKey() -> [UInt8] {
    let modulus: [UInt8] = [0x02, 0x82, 0x01, 0x01, 0x00] + [0xC5] + Array(repeating: 0x5A, count: 255)
    let body: [UInt8] = [0x02, 0x01, 0x00] + modulus + [0x02, 0x03, 0x01, 0x00, 0x01]
    return [0x30, 0x82, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
}

@Suite struct CertificateDetectorTests {

    // MARK: - accepts

    @Test func acceptsKnownExtensions() {
        for ext in ["pem", "crt", "cer", "der", "cert", "key", "pub", "p8", "p12", "pfx", "csr", "crl"] {
            #expect(detector.accepts(RelativePath("file.\(ext)")), "should accept .\(ext)")
            #expect(detector.accepts(RelativePath("file.\(ext.uppercased())")), "should accept .\(ext.uppercased())")
        }
        #expect(!detector.accepts(RelativePath("file.swift")))
        #expect(!detector.accepts(RelativePath("file.go")))
    }

    // MARK: - RSA PEM certificate

    @Test func rsaPEMCertificate() {
        let result = detector.detect(fixture("rsa2048.cert.pem"))

        // No diagnostics expected
        #expect(result.diagnostics.isEmpty)

        // Expect: cert asset + sig alg asset + key alg asset + pub key asset = 4
        #expect(result.assets.count == 4)

        // Certificate asset
        let certID = CryptoAssetID.certificate(sha256: "b6cc0c5c9e2b14a37efb27687b41ddffb5ac1ec5fa49107df10f6b7a2b7db3de")
        guard let cert = result.assets.first(where: { $0.id == certID }) else {
            Issue.record("RSA cert asset not found")
            return
        }
        #expect(cert.name == "Test RSA")
        guard case .certificate(let props) = cert.kind else {
            Issue.record("RSA cert not .certificate kind")
            return
        }
        #expect(props.format == "X.509")
        #expect(props.fileExtension == "pem")
        #expect(props.subjectName?.contains("Test RSA") == true)
        #expect(props.issuerName?.contains("Test RSA") == true)
        #expect(props.notValidBefore != nil)
        #expect(props.notValidAfter != nil)

        // Signature algorithm
        let sigAlgID = CryptoAssetID.algorithm("RSASSA-PKCS1-v1_5-SHA256")
        #expect(result.assets.contains { $0.id == sigAlgID })
        #expect(props.signatureAlgorithm == sigAlgID)

        // Public key asset
        let pubKeyID = CryptoAssetID.relatedMaterial("public-key:08eeda88abb2a696177900f2b6c146928b31919634e53341ea593ea536e58e94")
        #expect(result.assets.contains { $0.id == pubKeyID })
        #expect(props.subjectPublicKey == pubKeyID)

        guard let pubKey = result.assets.first(where: { $0.id == pubKeyID }),
              case .relatedMaterial(let keyProps) = pubKey.kind else {
            Issue.record("Public key asset not found")
            return
        }
        #expect(keyProps.type == .publicKey)
        #expect(keyProps.size == 2048)
        #expect(keyProps.format == "SPKI")

        // Key algorithm asset
        let keyAlgID = CryptoAssetID.algorithm("RSA-2048")
        #expect(result.assets.contains { $0.id == keyAlgID })
        #expect(keyProps.algorithm == keyAlgID)
    }

    // MARK: - DER certificate

    @Test func rsaDERCertificate() {
        let result = detector.detect(fixture("rsa2048.cert.der"))
        #expect(result.diagnostics.isEmpty)
        // Same fingerprint as the PEM cert since same DER bytes
        let certID = CryptoAssetID.certificate(sha256: "b6cc0c5c9e2b14a37efb27687b41ddffb5ac1ec5fa49107df10f6b7a2b7db3de")
        guard let cert = result.assets.first(where: { $0.id == certID }) else {
            Issue.record("DER cert asset not found")
            return
        }
        #expect(cert.name == "Test RSA")
        guard case .certificate(let props) = cert.kind else { return }
        #expect(props.fileExtension == "der")
        #expect(props.format == "X.509")
    }

    // MARK: - EC P-256 PEM certificate

    @Test func ecP256PEMCertificate() {
        let result = detector.detect(fixture("ec-p256.cert.pem"))
        #expect(result.diagnostics.isEmpty)
        #expect(result.assets.count == 4)

        let certID = CryptoAssetID.certificate(sha256: "b00553e85f275481959b5950fe05ba2f91e597616512e8e35ca8b71f0e6fed89")
        guard let cert = result.assets.first(where: { $0.id == certID }) else {
            Issue.record("EC cert asset not found")
            return
        }
        #expect(cert.name == "Test EC")

        guard case .certificate(let props) = cert.kind else { return }
        #expect(props.signatureAlgorithm == CryptoAssetID.algorithm("ECDSA-SHA256"))

        // Public key: P-256 curve, 256 bits
        guard let pubKeyID = props.subjectPublicKey,
              let pubKey = result.assets.first(where: { $0.id == pubKeyID }),
              case .relatedMaterial(let keyProps) = pubKey.kind else {
            Issue.record("EC public key not found")
            return
        }
        #expect(keyProps.size == 256)
        #expect(keyProps.algorithm == CryptoAssetID.algorithm("EC-P256"))
        #expect(pubKey.name == "EC-P256 public key")
    }

    // MARK: - Certificates a validating parser rejects

    @Test func rsaPSSCertificateWithParameters() {
        let result = detector.detect(fixture("rsa-pss.cert.der"))
        #expect(result.diagnostics.isEmpty)
        let certID = CryptoAssetID.certificate(sha256: "2b741391e07b26f7af39c1745948c3b88385f31c5d9485b5dcf76712ccc89db9")
        guard let cert = result.assets.first(where: { $0.id == certID }), case .certificate(let props) = cert.kind
        else { Issue.record("PSS certificate not found"); return }
        #expect(cert.name == "Test RSA-PSS")
        #expect(props.signatureAlgorithm == CryptoAssetID.algorithm("RSASSA-PSS-SHA256"))
        #expect(result.assets.contains { $0.name == "RSA-2048 public key" })
    }

    @Test func ecCertificateWithExplicitCurveParameters() {
        let result = detector.detect(fixture("ec-p384-explicit.cert.der"))
        #expect(result.diagnostics.isEmpty)
        let certID = CryptoAssetID.certificate(sha256: "97ab55c1b107d03d815aa4f78375f53516b49645cfc71dc8381f7a7a7c8b10af")
        guard let cert = result.assets.first(where: { $0.id == certID }), case .certificate(let props) = cert.kind
        else { Issue.record("explicit-curve certificate not found"); return }
        #expect(props.signatureAlgorithm == CryptoAssetID.algorithm("ECDSA-SHA384"))
        #expect(props.notValidAfter != nil)
        guard let key = result.assets.first(where: { $0.id == props.subjectPublicKey }),
              case .relatedMaterial(let keyProps) = key.kind
        else { Issue.record("public key not found"); return }
        #expect(keyProps.algorithm == CryptoAssetID.algorithm("EC-P384"))
        #expect(keyProps.size == 384)
    }

    // MARK: - Ed25519 PEM certificate

    @Test func ed25519PEMCertificate() {
        let result = detector.detect(fixture("ed25519.cert.pem"))
        #expect(result.diagnostics.isEmpty)

        let certID = CryptoAssetID.certificate(sha256: "e0f8a94b7bae228d66d297352b26bd4126f2f01aaf2d9a77aeaeebd9ddd719d3")
        guard let cert = result.assets.first(where: { $0.id == certID }) else {
            Issue.record("Ed25519 cert asset not found")
            return
        }
        #expect(cert.name == "Test Ed25519")

        guard case .certificate(let props) = cert.kind else { return }
        // Ed25519 signature algorithm == Ed25519 key algorithm, both map to Algorithms.eddsa(curve: .ed25519)
        #expect(props.signatureAlgorithm == CryptoAssetID.algorithm("Ed25519"))
        #expect(result.assets.contains { $0.id == CryptoAssetID.algorithm("Ed25519") })
    }

    // MARK: - PEM bundle (2 certs)

    @Test func pemBundle() {
        let result = detector.detect(fixture("bundle.pem"))
        #expect(result.diagnostics.isEmpty)

        // RSA + EC: each yields cert + sigAlg + keyAlg + pubKey = 4 assets each
        // But Ed25519 sig and key share one AlgorithmSpec — not applicable here
        // RSA-2048: sigAlg = RSASSA-PKCS1-v1_5-SHA256, keyAlg = RSA-2048 (2 distinct)
        // EC-P256: sigAlg = ECDSA-SHA256, keyAlg = ECDSA-P256 (2 distinct)
        // Total: 4 + 4 = 8 assets
        #expect(result.assets.count == 8)

        let rsaCertID = CryptoAssetID.certificate(sha256: "b6cc0c5c9e2b14a37efb27687b41ddffb5ac1ec5fa49107df10f6b7a2b7db3de")
        let ecCertID = CryptoAssetID.certificate(sha256: "b00553e85f275481959b5950fe05ba2f91e597616512e8e35ca8b71f0e6fed89")
        #expect(result.assets.contains { $0.id == rsaCertID })
        #expect(result.assets.contains { $0.id == ecCertID })
    }

    // MARK: - RSA PKCS#1 private key PEM

    @Test func rsaPrivateKeyPEM() {
        let result = detector.detect(InputFile(path: RelativePath("rsa-private.pem"), data: pem("RSA " + "PRIVATE KEY", fakePKCS1RSAKey())))

        // Warning about committed private key
        let warnings = result.diagnostics.filter { $0.severity == .warning }
        #expect(!warnings.isEmpty, "Should warn about committed private key")
        #expect(warnings.first?.message.lowercased().contains("private key") == true)

        // Private key asset
        let keyAssets = result.assets.filter {
            if case .relatedMaterial(let p) = $0.kind { return p.type == .privateKey }
            return false
        }
        #expect(!keyAssets.isEmpty)
        guard let keyAsset = keyAssets.first,
              case .relatedMaterial(let props) = keyAsset.kind else { return }
        #expect(props.format == "PKCS#1")
        #expect(props.size == 2048)
        #expect(props.algorithm == CryptoAssetID.algorithm("RSA-2048"))

        // ID is a relatedMaterial private-key:<sha256>
        #expect(keyAsset.id.rawValue.hasPrefix("crypto:related-crypto-material:private-key:"))
    }

    // MARK: - Encrypted PKCS#8 private key

    @Test func encryptedPKCS8PrivateKey() {
        let result = detector.detect(InputFile(path: RelativePath("encrypted-pkcs8.pem"), data: pem("ENCRYPTED " + "PRIVATE KEY", [0x30, 0x03, 0x02, 0x01, 0x00])))

        let warnings = result.diagnostics.filter { $0.severity == .warning }
        #expect(!warnings.isEmpty, "Should warn about committed private key")

        let keyAssets = result.assets.filter {
            if case .relatedMaterial(let p) = $0.kind { return p.type == .privateKey }
            return false
        }
        #expect(!keyAssets.isEmpty)
        guard let keyAsset = keyAssets.first,
              case .relatedMaterial(let props) = keyAsset.kind else { return }
        // Encrypted key: format PKCS#8, no algorithm/size (can't read without decryption)
        #expect(props.format == "PKCS#8")
        // No size/algorithm since it's encrypted
        _ = keyAsset
    }

    // MARK: - PKCS#12 container

    @Test func pkcs12Container() {
        let result = detector.detect(InputFile(path: RelativePath("bundle.p12"), data: Data([0x30, 0x03, 0x02, 0x01, 0x03])))

        let warnings = result.diagnostics.filter { $0.severity == .warning }
        #expect(!warnings.isEmpty, "Should warn about committed private key in PKCS#12")

        let keyAssets = result.assets.filter {
            if case .relatedMaterial(let p) = $0.kind { return p.type == .privateKey }
            return false
        }
        #expect(!keyAssets.isEmpty)
        guard let keyAsset = keyAssets.first,
              case .relatedMaterial(let props) = keyAsset.kind else { return }
        #expect(props.format == "PKCS#12")
        #expect(keyAsset.id.rawValue.hasPrefix("crypto:related-crypto-material:private-key:"))
    }

    // MARK: - RSA public key (SPKI PEM)

    @Test func extensionlessDERCertificate() {
        let data = fixture("rsa2048.cert.der").data
        let file = InputFile(path: RelativePath("certificates/B6CC0C5C9E2B14A3"), data: data)
        #expect(detector.accepts(file.path))
        let result = detector.detect(file)
        #expect(result.diagnostics.isEmpty)
        #expect(result.assets.contains {
            $0.id == .certificate(sha256: "b6cc0c5c9e2b14a37efb27687b41ddffb5ac1ec5fa49107df10f6b7a2b7db3de")
        })
    }

    @Test func extensionlessFileThatIsNotCryptoIsIgnoredQuietly() {
        let file = InputFile(path: RelativePath("Makefile"), data: Data("build:\n\tswift build\n".utf8))
        let result = detector.detect(file)
        #expect(result.assets.isEmpty)
        #expect(result.diagnostics.isEmpty)
    }

    @Test func bareDERPublicKey() {
        let result = detector.detect(fixture("ec-p256.spki.der"))
        #expect(result.diagnostics.isEmpty)
        let pubKeyID = CryptoAssetID.relatedMaterial("public-key:21e87a9a72184dd65b1984c6cb004ac60bc8358137954a1003fabc20a7403f7e")
        let pubKey = result.assets.first { $0.id == pubKeyID }
        #expect(pubKey?.name == "EC-P256 public key")
    }

    @Test func derCRLIsNotReportedAsUnparsed() {
        let result = detector.detect(fixture("empty.crl"))
        #expect(result.assets.isEmpty)
        #expect(result.diagnostics.isEmpty)
    }

    @Test func rsaPublicKeyPEM() {
        let result = detector.detect(fixture("rsa-public.pub"))
        #expect(result.diagnostics.isEmpty)

        let pubKeyID = CryptoAssetID.relatedMaterial("public-key:08eeda88abb2a696177900f2b6c146928b31919634e53341ea593ea536e58e94")
        #expect(result.assets.contains { $0.id == pubKeyID })

        guard let pubKey = result.assets.first(where: { $0.id == pubKeyID }),
              case .relatedMaterial(let props) = pubKey.kind else {
            Issue.record("Public key asset not found")
            return
        }
        #expect(props.type == .publicKey)
        #expect(props.size == 2048)
        #expect(props.format == "SPKI")
    }

    // MARK: - Garbage / parse failure

    @Test func garbagePEM() {
        let result = detector.detect(fixture("garbage.pem"))

        // No valid assets
        #expect(result.assets.isEmpty)
        // A note diagnostic explaining the skip
        let notes = result.diagnostics.filter { $0.severity == .note }
        #expect(!notes.isEmpty, "Should emit a note for unparseable certificate")
    }

    // MARK: - Occurrences

    @Test func pemOccurrenceUsesFilePath() {
        let result = detector.detect(fixture("rsa2048.cert.pem"))
        for asset in result.assets {
            for occ in asset.occurrences {
                #expect(occ.path == RelativePath("rsa2048.cert.pem"))
            }
        }
    }

    @Test func pemBundleOccurrenceLinesDistinct() {
        let result = detector.detect(fixture("bundle.pem"))
        let certAssets = result.assets.filter {
            if case .certificate(_) = $0.kind { return true }
            return false
        }
        // Both certs should have occurrences; the second starts on a later line
        #expect(certAssets.count == 2)
        let lines = Set(certAssets.flatMap { $0.occurrences }.compactMap { $0.line })
        #expect(lines.count == 2, "Two certs should have different line numbers")
    }
}

// MARK: - Review-probe behavior tests (Findings 1, 11, 13, 15)

@Suite struct CertReviewFindingTests {
    // Finding 1: CRLF line endings in PEM should not break BEGIN/END detection
    @Test func crlfPEMParsesCorrectly() throws {
        let lf = try String(contentsOf: fixturesDir.appendingPathComponent("rsa2048.cert.pem"), encoding: .utf8)
        let crlf = lf.replacingOccurrences(of: "\n", with: "\r\n")
        let file = InputFile(path: RelativePath("crlf.pem"), data: Data(crlf.utf8))
        let result = detector.detect(file)
        #expect(result.diagnostics.filter { $0.severity != .note }.isEmpty, "CRLF PEM should parse without warnings")
        #expect(result.assets.count == 4, "CRLF PEM should produce same assets as LF PEM")
    }

    // Finding 11: EC public key SPKI → EC-P256, not ECDSA-P256
    @Test func ecPublicKeySpkiIsECNotECDSA() {
        let result = detector.detect(fixture("ec-p256.cert.pem"))
        guard let pubKeyID = (result.assets.compactMap { asset -> CryptoAssetID? in
            if case .certificate(let p) = asset.kind { return p.subjectPublicKey }
            return nil
        }).first,
        let pubKey = result.assets.first(where: { $0.id == pubKeyID }),
        case .relatedMaterial(let keyProps) = pubKey.kind
        else { Issue.record("EC public key not found"); return }
        #expect(pubKey.name == "EC-P256 public key")
        #expect(keyProps.algorithm == CryptoAssetID.algorithm("EC-P256"))
        #expect(!pubKey.name.contains("ECDSA"))
    }

    // Finding 13: RSA modulus bit count is accurate (not just bytes * 8)
    @Test func rsaModulusBitCountIsAccurate() {
        let result = detector.detect(fixture("rsa2048.cert.pem"))
        guard let pubKeyID = (result.assets.compactMap { asset -> CryptoAssetID? in
            if case .certificate(let p) = asset.kind { return p.subjectPublicKey }
            return nil
        }).first,
        let pubKey = result.assets.first(where: { $0.id == pubKeyID }),
        case .relatedMaterial(let keyProps) = pubKey.kind
        else { Issue.record("RSA public key not found"); return }
        // 2048-bit RSA key must report exactly 2048
        #expect(keyProps.size == 2048)
    }

    // Finding 15: RSA PUBLIC KEY (PKCS#1) PEM block → RSA key asset with size
    @Test func rsaPKCS1PublicKeyPEM() {
        let result = detector.detect(fixture("rsa-public-pkcs1.pem"))
        #expect(result.diagnostics.filter { $0.severity == .warning }.isEmpty)
        let keyAssets = result.assets.filter {
            if case .relatedMaterial(let p) = $0.kind { return p.type == .publicKey }
            return false
        }
        #expect(!keyAssets.isEmpty, "RSA PUBLIC KEY PEM must produce a public key asset")
        guard let pubKey = keyAssets.first,
              case .relatedMaterial(let props) = pubKey.kind else { return }
        #expect(props.size == 2048)
        #expect(props.algorithm == CryptoAssetID.algorithm("RSA-2048"))
    }
    @Test func explicitBrainpoolP512r1KeyKeepsItsCurve() {
        let result = detector.detect(fixture("ec-bp512r1-explicit.pub"))
        #expect(result.assets.contains { $0.name == "EC-brainpoolP512r1 public key" })
    }
    @Test func explicitKeyWithAStandardPrimeButOtherCoefficientIsNotThatCurve() {
        let result = detector.detect(fixture("ec-p256-prime-other-b.pub"))
        #expect(!result.assets.isEmpty)
        #expect(!result.assets.contains { $0.name.contains("P256") || $0.name.contains("secp256r1") })
    }

    @Test func mldsaCertificateNamesSignatureAndKey() {
        let result = detector.detect(fixture("mldsa65.cert.pem"))
        #expect(result.diagnostics.isEmpty)
        guard let cert = result.assets.first(where: { $0.name == "Test ML-DSA-65" }),
              case .certificate(let props) = cert.kind else {
            Issue.record("ML-DSA cert asset not found")
            return
        }
        #expect(props.signatureAlgorithm == CryptoAssetID.algorithm("ML-DSA-65"))
        guard let key = result.assets.first(where: { $0.id == props.subjectPublicKey }),
              case .relatedMaterial(let keyProps) = key.kind else {
            Issue.record("public key not found")
            return
        }
        #expect(keyProps.algorithm == CryptoAssetID.algorithm("ML-DSA-65"))
        #expect(keyProps.size == nil)
        let alg = result.assets.first { $0.id == CryptoAssetID.algorithm("ML-DSA-65") }
        #expect(alg?.oid == "2.16.840.1.101.3.4.3.18")
    }

    @Test func mlkemPublicKeyNamesTheParameterSet() {
        let result = detector.detect(fixture("mlkem768.pub"))
        #expect(result.diagnostics.isEmpty)
        #expect(result.assets.contains { $0.name == "ML-KEM-768 public key" })
        let key = result.assets.first { if case .relatedMaterial = $0.kind { true } else { false } }
        guard case .relatedMaterial(let props)? = key?.kind else { Issue.record("no key"); return }
        #expect(props.algorithm == CryptoAssetID.algorithm("ML-KEM-768"))
        #expect(props.size == nil)
    }
}
