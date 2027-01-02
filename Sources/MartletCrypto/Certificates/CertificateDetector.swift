import Crypto
import Foundation
import MartletCatalogers
import MartletModel
import SwiftASN1
import X509

/// Reads certificates and keys committed to the repository.
public struct CertificateDetector: CryptoDetector {
    public let name = "certificate"

    private static let acceptedExtensions: Set<String> = [
        "pem", "crt", "cer", "der", "cert", "key", "pub", "p8", "p12", "pfx", "csr", "crl",
    ]

    public init() {}

    public func accepts(_ path: RelativePath) -> Bool {
        let last = path.lastComponent
        // Extensionless files are read too: trust stores often name DER certificates by their hash.
        guard let dot = last.lastIndex(of: ".") else { return true }
        return Self.acceptedExtensions.contains(last[last.index(after: dot)...].lowercased())
    }

    public func detect(_ file: InputFile) -> CryptoDetection {
        let ext = fileExtension(file.path)

        // PKCS#12 is binary — no PEM blocks inside, detect as container
        if ext == "p12" || ext == "pfx" {
            return detectPKCS12(file)
        }

        // PEM: UTF-8 text with -----BEGIN markers
        if let text = String(data: file.data, encoding: .utf8), text.contains("-----BEGIN ") {
            return detectPEM(text, file: file)
        }

        // DER fallback
        return detectDERFile([UInt8](file.data), file: file)
    }

    // MARK: - PEM

    private func detectPEM(_ text: String, file: InputFile) -> CryptoDetection {
        var assets: [CryptoAsset] = []
        var diagnostics: [Diagnostic] = []
        let ext = fileExtension(file.path)
        let blocks = pemBlocks(from: text)

        if blocks.isEmpty {
            diagnostics.append(Diagnostic(severity: .note, source: file.path, message: "Skipped: no PEM blocks found"))
            return CryptoDetection(assets: assets, diagnostics: diagnostics)
        }

        for block in blocks {
            let occurrence = CryptoOccurrence(path: file.path, line: block.line)
            switch block.header {
            case "CERTIFICATE", "TRUSTED CERTIFICATE":
                if let cert = X509Structure(der: block.der) {
                    assets.append(contentsOf: makeCertificateAssets(cert, derBytes: block.der, occurrence: occurrence, ext: ext))
                } else {
                    diagnostics.append(Diagnostic(severity: .note, source: file.path,
                        message: "Skipped: certificate at line \(block.line ?? 0) did not parse"))
                }
            case "PRIVATE KEY":
                let (a, d) = privateKeyAssets(derBytes: block.der, format: "PKCS#8", occurrence: occurrence)
                assets.append(contentsOf: a); diagnostics.append(contentsOf: d)
            case "RSA PRIVATE KEY":
                let (a, d) = privateKeyAssets(derBytes: block.der, format: "PKCS#1", occurrence: occurrence,
                    keyInfo: rsaPrivateKeyInfo(block.der))
                assets.append(contentsOf: a); diagnostics.append(contentsOf: d)
            case "EC PRIVATE KEY":
                let (a, d) = privateKeyAssets(derBytes: block.der, format: "SEC1", occurrence: occurrence)
                assets.append(contentsOf: a); diagnostics.append(contentsOf: d)
            case "OPENSSH PRIVATE KEY":
                let (a, d) = privateKeyAssets(derBytes: block.der, format: "OpenSSH", occurrence: occurrence)
                assets.append(contentsOf: a); diagnostics.append(contentsOf: d)
            case "ENCRYPTED PRIVATE KEY":
                // Can't read algorithm without decrypting; emit asset without algorithm/size
                let (a, d) = privateKeyAssets(derBytes: block.der, format: "PKCS#8", occurrence: occurrence)
                assets.append(contentsOf: a); diagnostics.append(contentsOf: d)
            case "PUBLIC KEY":
                assets.append(contentsOf: spkiAssets(spkiDER: block.der, occurrence: occurrence))
            case "RSA PUBLIC KEY":
                // PKCS#1 RSAPublicKey ::= SEQUENCE { INTEGER(modulus), INTEGER(e) }
                assets.append(contentsOf: rsaPKCS1PublicKeyAssets(block.der, occurrence: occurrence))
            case "CERTIFICATE REQUEST":
                // Emit signature algorithm only
                if let spec = csrSignatureAlgorithm(block.der) {
                    assets.append(spec.asset([.sign, .verify], at: occurrence))
                }
            case "X509 CRL":
                break
            default:
                diagnostics.append(Diagnostic(severity: .note, source: file.path,
                    message: "Skipped: unknown PEM block type '\(block.header)'"))
            }
        }

        return CryptoDetection(assets: assets, diagnostics: diagnostics)
    }

    private struct PEMBlock {
        let header: String
        let der: [UInt8]
        let line: Int?
    }

    private func pemBlocks(from text: String) -> [PEMBlock] {
        var result: [PEMBlock] = []
        // "\r\n" is one Character, so splitting on "\n" misses CRLF lines outside Darwin's NSString.
        let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
        var i = 0
        while i < lines.count {
            let line = lines[i].trimmingCharacters(in: .whitespacesAndNewlines)
            if line.hasPrefix("-----BEGIN "), line.hasSuffix("-----") {
                let header = String(line.dropFirst(11).dropLast(5))
                let beginLine = i + 1  // 1-based
                var b64Parts: [String] = []
                i += 1
                while i < lines.count {
                    let l = lines[i].trimmingCharacters(in: .whitespacesAndNewlines)
                    if l.hasPrefix("-----END ") { break }
                    if !l.isEmpty { b64Parts.append(l) }
                    i += 1
                }
                let b64 = b64Parts.joined()
                if let data = Data(base64Encoded: b64, options: .ignoreUnknownCharacters), !data.isEmpty {
                    result.append(PEMBlock(header: header, der: [UInt8](data), line: beginLine))
                }
            }
            i += 1
        }
        return result
    }

    // MARK: - DER file

    private func detectDERFile(_ bytes: [UInt8], file: InputFile) -> CryptoDetection {
        let ext = fileExtension(file.path)
        let occurrence = CryptoOccurrence(path: file.path, line: nil)

        // Try as X.509 certificate
        if let cert = X509Structure(der: bytes) {
            return CryptoDetection(assets: makeCertificateAssets(cert, derBytes: bytes, occurrence: occurrence, ext: ext))
        }

        // For .p8 / .key: try PKCS#8 private key DER
        if ext == "p8" || ext == "key", let result = tryPKCS8DER(bytes, occurrence: occurrence) {
            return result
        }

        // SPKI public key DER: any .pub, or another extension when the key algorithm is one Martlet names
        if ext == "pub" || parseKeyInfoFromSPKI(bytes).0 != nil {
            let assets = spkiAssets(spkiDER: bytes, occurrence: occurrence)
            if !assets.isEmpty { return CryptoDetection(assets: assets) }
        }

        // A CRL lists revocations, not crypto assets; the PEM path skips it too. An extensionless file
        // that is neither is not a crypto file at all.
        if ext == "crl" || ext.isEmpty { return CryptoDetection() }

        return CryptoDetection(diagnostics: [
            Diagnostic(severity: .note, source: file.path, message: "Skipped: file did not parse as a known DER format"),
        ])
    }

    // A PKCS#8 PrivateKeyInfo starts with SEQUENCE { INTEGER(0), AlgorithmIdentifier, OCTET STRING }
    private func tryPKCS8DER(_ bytes: [UInt8], occurrence: CryptoOccurrence) -> CryptoDetection? {
        guard let root = try? DER.parse(bytes) else { return nil }
        guard case .constructed(let coll) = root.content else { return nil }
        let children = Array(coll)
        guard children.count >= 3 else { return nil }
        guard case .primitive(let verBytes) = children[0].content else { return nil }
        guard verBytes.count == 1, verBytes.first == 0x00 else { return nil }
        let (a, d) = privateKeyAssets(derBytes: bytes, format: "PKCS#8", occurrence: occurrence)
        return CryptoDetection(assets: a, diagnostics: d)
    }

    // MARK: - PKCS#12

    private func detectPKCS12(_ file: InputFile) -> CryptoDetection {
        let occurrence = CryptoOccurrence(path: file.path, line: nil)
        let fp = sha256Hex([UInt8](file.data))
        let id = CryptoAssetID.relatedMaterial("private-key:\(fp)")
        let props = RelatedMaterialProperties(type: .privateKey, format: "PKCS#12")
        let asset = CryptoAsset(id: id, name: "PKCS#12 private key", kind: .relatedMaterial(props), occurrences: [occurrence])
        let warning = Diagnostic(severity: .warning, source: file.path,
            message: "Private key committed to the repository")
        return CryptoDetection(assets: [asset], diagnostics: [warning])
    }

    // MARK: - Certificate assets

    private func makeCertificateAssets(
        _ cert: X509Structure, derBytes: [UInt8], occurrence: CryptoOccurrence, ext: String
    ) -> [CryptoAsset] {
        var assets: [CryptoAsset] = []
        let certID = CryptoAssetID.certificate(sha256: sha256Hex(derBytes))
        let subjectStr = cert.subject.description
        let issuerStr = cert.issuer.description
        let name = commonName(of: cert.subject) ?? subjectStr

        let sigSpec = cert.signatureAlgorithm
        if let spec = sigSpec {
            assets.append(spec.asset([.verify], at: occurrence))
        }

        let (pubAssets, pubKeyID) = buildPublicKeyAssets(spkiBytes: cert.subjectPublicKeyInfo, occurrence: occurrence)
        assets.append(contentsOf: pubAssets)

        let certProps = CertificateProperties(
            subjectName: subjectStr, issuerName: issuerStr,
            notValidBefore: cert.notValidBefore, notValidAfter: cert.notValidAfter,
            signatureAlgorithm: sigSpec.map { .algorithm($0.name) },
            subjectPublicKey: pubKeyID, format: "X.509",
            fileExtension: ext.isEmpty ? nil : ext)

        assets.append(CryptoAsset(id: certID, name: name, kind: .certificate(certProps), occurrences: [occurrence]))
        return assets
    }

    // MARK: - Public key assets

    private func spkiAssets(spkiDER: [UInt8], occurrence: CryptoOccurrence) -> [CryptoAsset] {
        guard let root = try? DER.parse(spkiDER),
              case .constructed(_) = root.content
        else { return [] }
        return buildPublicKeyAssets(spkiBytes: spkiDER, occurrence: occurrence).0
    }

    private func buildPublicKeyAssets(spkiBytes: [UInt8], occurrence: CryptoOccurrence)
        -> ([CryptoAsset], CryptoAssetID?)
    {
        let spkiFP = sha256Hex(spkiBytes)
        let pubKeyID = CryptoAssetID.relatedMaterial("public-key:\(spkiFP)")
        let (keySpec, keySize) = parseKeyInfoFromSPKI(spkiBytes)

        var result: [CryptoAsset] = []
        if let spec = keySpec {
            result.append(spec.asset([], at: occurrence))
        }
        let props = RelatedMaterialProperties(
            type: .publicKey, size: keySize, format: "SPKI",
            algorithm: keySpec.map { .algorithm($0.name) })
        result.append(CryptoAsset(id: pubKeyID, name: "\(keySpec?.name ?? "unknown") public key",
            kind: .relatedMaterial(props), occurrences: [occurrence]))
        return (result, pubKeyID)
    }

    // MARK: - PKCS#1 RSA public key

    private func rsaPKCS1PublicKeyAssets(_ der: [UInt8], occurrence: CryptoOccurrence) -> [CryptoAsset] {
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        guard let root = try? DER.parse(der),
              case .constructed(let coll) = root.content else { return [] }
        let children = Array(coll)
        guard let modNode = children.first,
              case .primitive(let modBytes) = modNode.content else { return [] }
        let significantBytes = modBytes.drop(while: { $0 == 0x00 })
        guard let topByte = significantBytes.first else { return [] }
        let bits = significantBytes.count * 8 - topByte.leadingZeroBitCount
        let keySpec = Algorithms.rsa(bits: bits)
        let fp = sha256Hex(der)
        let pubKeyID = CryptoAssetID.relatedMaterial("public-key:\(fp)")
        let props = RelatedMaterialProperties(type: .publicKey, size: bits, format: "PKCS#1",
            algorithm: .algorithm(keySpec.name))
        return [
            keySpec.asset([], at: occurrence),
            CryptoAsset(id: pubKeyID, name: "\(keySpec.name) public key",
                kind: .relatedMaterial(props), occurrences: [occurrence]),
        ]
    }

    // MARK: - Private key assets

    private func privateKeyAssets(
        derBytes: [UInt8], format: String, occurrence: CryptoOccurrence,
        keyInfo: (spec: AlgorithmSpec, bits: Int)? = nil
    ) -> ([CryptoAsset], [Diagnostic]) {
        let fp = sha256Hex(derBytes)
        let id = CryptoAssetID.relatedMaterial("private-key:\(fp)")
        var result: [CryptoAsset] = []

        if let (spec, bits) = keyInfo {
            result.append(spec.asset([], at: occurrence))
            let props = RelatedMaterialProperties(type: .privateKey, size: bits, format: format,
                algorithm: .algorithm(spec.name))
            result.append(CryptoAsset(id: id, name: "\(spec.name) private key", kind: .relatedMaterial(props),
                occurrences: [occurrence]))
        } else {
            let props = RelatedMaterialProperties(type: .privateKey, format: format)
            result.append(CryptoAsset(id: id, name: "\(format) private key", kind: .relatedMaterial(props),
                occurrences: [occurrence]))
        }

        let warning = Diagnostic(severity: .warning, source: occurrence.path,
            message: "Private key committed to the repository")
        return (result, [warning])
    }

    // MARK: - Key algorithm info from SPKI

    private func parseKeyInfoFromSPKI(_ spkiBytes: [UInt8]) -> (AlgorithmSpec?, Int?) {
        guard let root = try? DER.parse(spkiBytes) else { return (nil, nil) }
        guard case .constructed(let spkiColl) = root.content else { return (nil, nil) }
        let spkiChildren = Array(spkiColl)
        guard spkiChildren.count >= 2 else { return (nil, nil) }

        guard case .constructed(let algColl) = spkiChildren[0].content else { return (nil, nil) }
        let algChildren = Array(algColl)
        guard let oidNode = algChildren.first else { return (nil, nil) }
        guard let oid = try? ASN1ObjectIdentifier(derEncoded: oidNode, withIdentifier: .objectIdentifier) else {
            return (nil, nil)
        }

        switch oid {
        case [1, 2, 840, 113549, 1, 1, 1]:  // rsaEncryption
            let bits = extractRSAModulusBits(spkiChildren)
            return (Algorithms.rsa(bits: bits), bits)
        case [1, 2, 840, 113549, 1, 1, 10]:  // id-RSASSA-PSS
            // The key type is RSA; the PSS parameters describe how it may be used, not the key itself.
            let bits = extractRSAModulusBits(spkiChildren)
            return (Algorithms.rsa(bits: bits), bits)
        case [1, 2, 840, 10045, 2, 1]:  // id-ecPublicKey
            // Use ecKey: the SPKI alone does not reveal whether the key is for signing or key-agreement.
            let (curve, bits) = ecCurveFromParams(algChildren)
            return (Algorithms.ecKey(curve: curve), bits)
        case [1, 3, 101, 110]:  // id-X25519
            return (Algorithms.ecdh(curve: .x25519), 255)
        case [1, 3, 101, 111]:  // id-X448
            return (Algorithms.ecdh(curve: .x448), 448)
        case [1, 3, 101, 112]:  // id-Ed25519
            return (Algorithms.eddsa(curve: .ed25519), 255)
        case [1, 3, 101, 113]:  // id-Ed448
            return (Algorithms.eddsa(curve: .ed448), 448)
        default:
            let oidString = String(describing: oid)
            if let set = MLDSAParameterSet(oid: oidString) { return (Algorithms.mlDSA(set), nil) }
            if let set = MLKEMParameterSet(oid: oidString) { return (Algorithms.mlKEM(set), nil) }
            return (nil, nil)
        }
    }

    private func extractRSAModulusBits(_ spkiChildren: [ASN1Node]) -> Int? {
        // spkiChildren[1] is BIT STRING containing { SEQUENCE { INTEGER(modulus), ... } }
        guard case .primitive(var bitStringBytes) = spkiChildren[1].content,
              !bitStringBytes.isEmpty
        else { return nil }
        bitStringBytes = bitStringBytes.dropFirst()  // drop "unused bits" byte
        guard let inner = try? DER.parse([UInt8](bitStringBytes)) else { return nil }
        guard case .constructed(let seqColl) = inner.content else { return nil }
        let seqArray = Array(seqColl)
        guard let modNode = seqArray.first else { return nil }
        guard case .primitive(let modBytes) = modNode.content else { return nil }
        let significantBytes = modBytes.drop(while: { $0 == 0x00 })
        guard let topByte = significantBytes.first else { return nil }
        return significantBytes.count * 8 - topByte.leadingZeroBitCount
    }

    /// The curve of an id-ecPublicKey, from a named-curve OID or from explicit ECParameters. Explicit
    /// parameters name a curve only when the field prime is a standard curve's; otherwise only the size
    /// is known.
    private func ecCurveFromParams(_ algChildren: [ASN1Node]) -> (EllipticCurve?, Int?) {
        guard algChildren.count >= 2 else { return (nil, nil) }
        let params = algChildren[1]
        if let curveOID = try? ASN1ObjectIdentifier(derEncoded: params, withIdentifier: .objectIdentifier) {
            let curve: EllipticCurve? =
                switch String(describing: curveOID) {
                case "1.2.840.10045.3.1.7": .p256
                case "1.3.132.0.34": .p384
                case "1.3.132.0.35": .p521
                case "1.3.132.0.10": .secp256k1
                case "1.3.36.3.3.2.8.1.1.7": .brainpoolP256r1
                case "1.3.36.3.3.2.8.1.1.9": .brainpoolP320r1
                case "1.3.36.3.3.2.8.1.1.11": .brainpoolP384r1
                case "1.3.36.3.3.2.8.1.1.13": .brainpoolP512r1
                default: nil
                }
            return (curve, curve.map(Self.curveBits))
        }
        // ECParameters ::= SEQUENCE { version, fieldID SEQUENCE { fieldType, prime INTEGER },
        //                              curve SEQUENCE { a OCTET STRING, b OCTET STRING }, ... }
        guard case .constructed(let fields) = params.content else { return (nil, nil) }
        let ecParams = Array(fields)
        guard ecParams.count >= 2, case .constructed(let fieldID) = ecParams[1].content else { return (nil, nil) }
        let field = Array(fieldID)
        guard field.count >= 2, case .primitive(let primeBytes) = field[1].content else { return (nil, nil) }
        let prime = primeBytes.drop(while: { $0 == 0 })
        guard let top = prime.first else { return (nil, nil) }
        let bits = prime.count * 8 - top.leadingZeroBitCount
        func hex(_ bytes: some Collection<UInt8>) -> String {
            let digits = bytes.map { String(format: "%02x", $0) }.joined().drop { $0 == "0" }
            return digits.isEmpty ? "0" : String(digits)
        }
        guard ecParams.count >= 3, case .constructed(let curveSeq) = ecParams[2].content else { return (nil, bits) }
        let coefficients = Array(curveSeq)
        guard coefficients.count >= 2, case .primitive(let aBytes) = coefficients[0].content,
              case .primitive(let bBytes) = coefficients[1].content
        else { return (nil, bits) }
        return (ellipticCurvesByParameters["\(hex(prime)):\(hex(aBytes)):\(hex(bBytes))"], bits)
    }

    private static func curveBits(_ curve: EllipticCurve) -> Int {
        switch curve {
        case .p256, .secp256k1, .brainpoolP256r1: 256
        case .brainpoolP320r1: 320
        case .p384, .brainpoolP384r1: 384
        case .brainpoolP512r1: 512
        case .p521: 521
        case .x25519, .ed25519: 255
        case .x448, .ed448: 448
        }
    }

    // MARK: - CSR signature algorithm

    private func csrSignatureAlgorithm(_ csrDER: [UInt8]) -> AlgorithmSpec? {
        guard let root = try? DER.parse(csrDER) else { return nil }
        guard case .constructed(let coll) = root.content else { return nil }
        let csrChildren = Array(coll)
        guard csrChildren.count >= 2 else { return nil }
        return X509Structure.signatureAlgorithm(csrChildren[1])
    }

    // MARK: - RSA PKCS#1 private key size

    private func rsaPrivateKeyInfo(_ pkcs1DER: [UInt8]) -> (AlgorithmSpec, Int)? {
        // RSAPrivateKey ::= SEQUENCE { version INTEGER, modulus INTEGER, ... }
        guard let root = try? DER.parse(pkcs1DER) else { return nil }
        guard case .constructed(let coll) = root.content else { return nil }
        let children = Array(coll)
        guard children.count >= 2 else { return nil }
        guard case .primitive(let modBytes) = children[1].content else { return nil }
        let significantBytes = modBytes.drop(while: { $0 == 0x00 })
        guard let topByte = significantBytes.first else { return nil }
        let bits = significantBytes.count * 8 - topByte.leadingZeroBitCount
        return (Algorithms.rsa(bits: bits), bits)
    }

    // MARK: - Helpers

    private func commonName(of dn: X509.DistinguishedName) -> String? {
        for rdn in dn {
            for attr in rdn where attr.type == .RDNAttributeType.commonName {
                return "\(attr.value)"
            }
        }
        return nil
    }

    private func sha256Hex(_ bytes: [UInt8]) -> String {
        let digest = SHA256.hash(data: Data(bytes))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func fileExtension(_ path: RelativePath) -> String {
        let last = path.lastComponent
        guard let dot = last.lastIndex(of: ".") else { return "" }
        return String(last[last.index(after: dot)...]).lowercased()
    }
}
