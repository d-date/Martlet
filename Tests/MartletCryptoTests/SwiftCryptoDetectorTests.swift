import Foundation
import MartletCatalogers
import MartletCrypto
import MartletModel
import Testing

// MARK: - Helpers

private func detect(_ source: String, as name: String = "test.swift") -> CryptoDetection {
    let detector = SwiftCryptoDetector()
    let file = InputFile(path: RelativePath(name), data: Data(source.utf8))
    return detector.detect(file)
}

private func assetNames(_ source: String) -> Set<String> {
    Set(detect(source).assets.map(\.name))
}

private func singleAsset(_ source: String) -> CryptoAsset? {
    let assets = detect(source).assets
    return assets.count == 1 ? assets[0] : nil
}

// MARK: - Basic smoke (no crypto import → no findings)

@Suite struct NoImportTests {
    @Test func noImportNoMatch() {
        let src = "let hash = SHA256.hash(data: data)"
        #expect(detect(src).assets.isEmpty)
    }

    @Test func userTypeSHA256WithoutImport() {
        let src = """
        struct SHA256 { func hash(data: Data) -> Digest { fatalError() } }
        let d = SHA256().hash(data: Data())
        """
        #expect(detect(src).assets.isEmpty)
    }

    @Test func commentsNeverMatch() {
        let src = """
        import CryptoKit
        // AES.GCM.seal is used elsewhere
        /* SHA256 hash */
        """
        #expect(detect(src).assets.isEmpty)
    }

    @Test func stringLiteralsNeverMatch() {
        let src = """
        import CryptoKit
        let s = "AES.GCM.seal"
        let t = "SHA256"
        """
        #expect(detect(src).assets.isEmpty)
    }
}

// MARK: - CryptoKit / swift-crypto

@Suite struct CryptoKitTests {
    @Test func aesGCMSeal() {
        let src = """
        import CryptoKit
        let box = try AES.GCM.seal(msg, using: key)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "AES-GCM")
        #expect(asset?.functions.contains(.encrypt) == true)
        #expect(asset?.providers.contains(Providers.cryptoKit) == true)
        let occ = asset?.occurrences.first
        #expect(occ?.symbol == "AES.GCM.seal")
        #expect(occ?.line == 2)
    }

    @Test func aesGCMOpen() {
        let src = """
        import CryptoKit
        let plain = try AES.GCM.open(box, using: key)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "AES-GCM")
        #expect(asset?.functions.contains(.decrypt) == true)
    }

    @Test func chaChaPolySeal() {
        let src = """
        import CryptoKit
        let box = try ChaChaPoly.seal(msg, using: key)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "ChaCha20-Poly1305")
        #expect(asset?.functions.contains(.encrypt) == true)
        #expect(asset?.providers.contains(Providers.cryptoKit) == true)
    }

    @Test func sha256Hash() {
        let src = """
        import CryptoKit
        let digest = SHA256.hash(data: data)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "SHA-256")
        #expect(asset?.functions.contains(.digest) == true)
        #expect(asset?.providers.contains(Providers.cryptoKit) == true)
        #expect(asset?.occurrences.first?.symbol == "SHA256.hash")
    }

    @Test func sha384AndSha512() {
        let src = """
        import CryptoKit
        let d1 = SHA384.hash(data: data)
        let d2 = SHA512.hash(data: data)
        """
        let names = assetNames(src)
        #expect(names.contains("SHA-384"))
        #expect(names.contains("SHA-512"))
    }

    @Test func insecureSHA1andMD5() {
        let src = """
        import CryptoKit
        let h1 = Insecure.SHA1.hash(data: data)
        let h2 = Insecure.MD5.hash(data: data)
        """
        let names = assetNames(src)
        #expect(names.contains("SHA-1"))
        #expect(names.contains("MD5"))
    }

    @Test func hmacSHA256GenericParam() {
        let src = """
        import CryptoKit
        let mac = HMAC<SHA256>.authenticationCode(for: data, using: key)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "HMAC-SHA256")
        #expect(asset?.functions.contains(.tag) == true)
    }

    @Test func hkdfSHA384() {
        let src = """
        import CryptoKit
        let key = HKDF<SHA384>.deriveKey(inputKeyMaterial: ikm, outputByteCount: 32)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "HKDF-SHA384")
        #expect(asset?.functions.contains(.keyderive) == true)
    }

    @Test func p256SigningSign() {
        let src = """
        import CryptoKit
        let privKey = P256.Signing.PrivateKey()
        let sig = try privKey.signature(for: data)
        """
        let names = assetNames(src)
        #expect(names.contains("ECDSA-P256"))
    }

    @Test func p256SigningTypeAnnotation() {
        let src = """
        import CryptoKit
        let key: P256.Signing.PrivateKey = P256.Signing.PrivateKey()
        """
        // May produce duplicate occurrences from type annotation + call; both map to same asset.
        let names = assetNames(src)
        #expect(names.contains("ECDSA-P256"))
    }

    @Test func p256KeyAgreement() {
        let src = """
        import CryptoKit
        let priv = P256.KeyAgreement.PrivateKey()
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "ECDH-P256")
    }

    @Test func p384Signing() {
        let src = """
        import CryptoKit
        let key = P384.Signing.PrivateKey()
        """
        let names = assetNames(src)
        #expect(names.contains("ECDSA-P384"))
    }

    @Test func p521Signing() {
        let src = """
        import CryptoKit
        let key = P521.Signing.PrivateKey()
        """
        let names = assetNames(src)
        #expect(names.contains("ECDSA-P521"))
    }

    @Test func curve25519Signing() {
        let src = """
        import CryptoKit
        let key = Curve25519.Signing.PrivateKey()
        let sig = try key.signature(for: data)
        """
        let names = assetNames(src)
        #expect(names.contains("Ed25519"))
    }

    @Test func curve25519KeyAgreement() {
        let src = """
        import CryptoKit
        let key = Curve25519.KeyAgreement.PrivateKey()
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "X25519")
    }

    @Test func secureEnclaveP256HardwareEnvironment() {
        let src = """
        import CryptoKit
        let key = try SecureEnclave.P256.Signing.PrivateKey()
        """
        let names = assetNames(src)
        #expect(names.contains("ECDSA-P256 (hardware)"))
        let asset = detect(src).assets.first { $0.name == "ECDSA-P256 (hardware)" }
        let props = asset.flatMap { if case .algorithm(let p) = $0.kind { return p } else { return nil } }
        #expect(props?.executionEnvironment == .hardware)
    }

    @Test func hpkeSender() {
        let src = """
        import CryptoKit
        let sender = try HPKE.Sender(recipientKey: pub, ciphersuite: HPKE.Ciphersuite.P256_SHA256_AES_GCM_256, info: data)
        """
        let names = assetNames(src)
        #expect(names.contains("HPKE-P256-SHA256-AES-GCM-256"))
    }

    @Test func mlkem768() {
        let src = """
        import CryptoKit
        let key = MLKEM768.PrivateKey()
        """
        let names = assetNames(src)
        #expect(names.contains("ML-KEM-768"))
    }

    @Test func mlkem1024() {
        let src = """
        import CryptoKit
        let (ct, ss) = MLKEM1024.PublicKey().encapsulate()
        """
        let names = assetNames(src)
        #expect(names.contains("ML-KEM-1024"))
    }

    @Test func mldsa65() {
        let src = """
        import CryptoKit
        let key = MLDSA65.PrivateKey()
        """
        let names = assetNames(src)
        #expect(names.contains("ML-DSA-65"))
    }

    @Test func mldsa87() {
        let src = """
        import CryptoKit
        let key = MLDSA87.PrivateKey()
        """
        let names = assetNames(src)
        #expect(names.contains("ML-DSA-87"))
    }

    @Test func secureEnclaveMLKEM768() {
        let src = """
        import CryptoKit
        let key = try SecureEnclave.MLKEM768.PrivateKey()
        """
        let assets = detect(src).assets
        #expect(assets.map(\.name) == ["ML-KEM-768 (hardware)"])
        #expect(assets.first?.oid == "2.16.840.1.101.3.4.4.2")
    }

    @Test func secureEnclaveMLDSA87() {
        let src = """
        import CryptoKit
        let key = try SecureEnclave.MLDSA87.PrivateKey()
        """
        #expect(assetNames(src) == ["ML-DSA-87 (hardware)"])
    }

    @Test func xWingKEMIsXWing() {
        let src = """
        import CryptoKit
        let key = try XWingMLKEM768X25519.PrivateKey()
        """
        let assets = detect(src).assets
        #expect(assets.map(\.name) == ["X-Wing"])
        guard case .algorithm(let props)? = assets.first?.kind else { Issue.record("not an algorithm"); return }
        #expect(props.parameterSetIdentifier == "ML-KEM-768+X25519")
        #expect(props.nistQuantumSecurityLevel == 3)
        #expect(props.primitive == .combiner)
    }

    @Test func swiftCryptoProvider() {
        let src = """
        import Crypto
        let box = try AES.GCM.seal(msg, using: key)
        """
        let asset = singleAsset(src)
        #expect(asset?.providers.contains(Providers.swiftCrypto) == true)
        #expect(asset?.providers.contains(Providers.cryptoKit) == false)
    }

    @Test func dualImportCanImportBothProviders() {
        let src = """
        #if canImport(CryptoKit)
        import CryptoKit
        #else
        import Crypto
        #endif
        let box = try AES.GCM.seal(msg, using: key)
        """
        let asset = singleAsset(src)
        // Both providers attributed when both modules visible.
        #expect(asset?.providers.contains(Providers.cryptoKit) == true)
        #expect(asset?.providers.contains(Providers.swiftCrypto) == true)
    }
}

// MARK: - _CryptoExtras

@Suite struct CryptoExtrasTests {
    @Test func aesCBC() {
        let src = """
        import _CryptoExtras
        let ct = try AES._CBC.encrypt(plaintext, using: key)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "AES-CBC")
        #expect(asset?.functions.contains(.encrypt) == true)
        #expect(asset?.providers.contains(Providers.swiftCrypto) == true)
    }

    @Test func aesCTR() {
        let src = """
        import _CryptoExtras
        let ct = try AES._CTR.encrypt(plaintext, using: key)
        """
        let names = assetNames(src)
        #expect(names.contains("AES-CTR"))
    }

    @Test func aesCMAC() {
        let src = """
        import _CryptoExtras
        let mac = AES.CMAC.authenticate(data, using: key)
        """
        let names = assetNames(src)
        #expect(names.contains("AES-CMAC"))
    }

    @Test func rsaKeyAloneClaimsNoPadding() {
        let src = """
        import _CryptoExtras
        let key = try _RSA.Signing.PrivateKey(pemRepresentation: pem)
        """
        #expect(assetNames(src) == ["RSA"])
    }

    @Test func rsaSignaturePaddingDecidesTheScheme() {
        let src = """
        import _CryptoExtras
        let pss = try key.signature(for: digest, padding: .PSS)
        let ok = publicKey.isValidSignature(sig, for: digest, padding: .insecurePKCS1v1_5)
        """
        let assets = detect(src).assets
        let pss = assets.first { $0.name == "RSASSA-PSS" }
        let pkcs = assets.first { $0.name == "RSASSA-PKCS1-v1_5" }
        #expect(pss?.functions == [.sign])
        #expect(pss?.occurrences.first?.line == 2)
        #expect(pkcs?.functions == [.verify])
        #expect(pkcs?.occurrences.first?.line == 3)
    }

    @Test func rsaEncryptionPaddingDecidesTheScheme() {
        let src = """
        import _CryptoExtras
        let a = try key.encrypt(data, padding: .PKCS1_OAEP)
        let b = try key.decrypt(data, padding: .PKCS1_OAEP_SHA256)
        let c = try key.encrypt(data, padding: .insecurePKCS1v1_5)
        """
        let byName = Dictionary(grouping: detect(src).assets, by: \.name)
        #expect(byName["RSAES-OAEP-SHA1"]?.first?.functions == [.encrypt])
        #expect(byName["RSAES-OAEP-SHA256"]?.first?.functions == [.decrypt])
        #expect(byName["RSAES-PKCS1-v1_5"]?.first?.functions == [.encrypt])
    }

    @Test func paddingWithoutCryptoExtrasDoesNotMatch() {
        let src = "let s = try key.signature(for: d, padding: .PSS)"
        #expect(detect(src).assets.isEmpty)
    }

    @Test func rsaEncryption() {
        let src = """
        import _CryptoExtras
        let ct = try _RSA.Encryption.PublicKey(pemRepresentation: pem).encrypt(data, padding: .PKCS1_OAEP_SHA256)
        """
        let names = assetNames(src)
        #expect(names.contains("RSAES-OAEP-SHA256"))
    }

    @Test func pbkdf2() {
        let src = """
        import _CryptoExtras
        let key = try KDF.Insecure.PBKDF2.deriveKey(from: password, salt: salt, using: .sha256, outputByteCount: 32)
        """
        let names = assetNames(src)
        #expect(names.contains("PBKDF2"))
    }

    @Test func scrypt() {
        let src = """
        import _CryptoExtras
        let key = try KDF.Scrypt.deriveKey(from: password, salt: salt, outputByteCount: 32, blockSize: 8, rounds: 1024, parallelism: 1)
        """
        let names = assetNames(src)
        #expect(names.contains("scrypt"))
    }
}

// MARK: - Security framework

@Suite struct SecurityFrameworkTests {
    @Test func secRandomCopyBytes() {
        let src = """
        import Security
        var buf = [UInt8](repeating: 0, count: 32)
        SecRandomCopyBytes(kSecRandomDefault, buf.count, &buf)
        """
        let names = assetNames(src)
        #expect(names.contains("OS-CSPRNG"))
    }

    @Test func secKeyCreateRandomKeyRSA2048() {
        // Dictionary literal with simple identifier keys so extractSecKeyAttrs can inspect them.
        let src = """
        import Security
        let key = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048] as CFDictionary, nil)
        """
        let names = assetNames(src)
        #expect(names.contains("RSA-2048"))
    }

    @Test func secKeyCreateSignatureECDSA() {
        let src = """
        import Security
        let sig = SecKeyCreateSignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, data, nil)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "ECDSA-SHA256")
        #expect(asset?.functions.contains(.sign) == true)
        #expect(asset?.providers.contains(Providers.security) == true)
    }

    @Test func secKeyAlgorithmInAVariableIsNotGuessed() {
        let src = """
        import Security
        let sig = SecKeyCreateSignature(key, algorithm, data, nil)
        let ct = SecKeyCreateEncryptedData(key, algorithm, plaintext, nil)
        """
        #expect(assetNames(src) == ["unspecified-signature", "unspecified-pke"])
    }

    @Test func secKeyVerifySignature() {
        let src = """
        import Security
        let ok = SecKeyVerifySignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, data, sig, nil)
        """
        let asset = singleAsset(src)
        #expect(asset?.functions.contains(.verify) == true)
    }

    @Test func secKeyCreateEncryptedData() {
        let src = """
        import Security
        let ct = SecKeyCreateEncryptedData(key, kSecKeyAlgorithmRSAEncryptionOAEPSHA256, plaintext, nil)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "RSAES-OAEP-SHA256")
        #expect(asset?.functions.contains(.encrypt) == true)
    }
}

// MARK: - CommonCrypto

@Suite struct CommonCryptoTests {
    @Test func ccCryptAESCBC() {
        let src = """
        import CommonCrypto
        CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, kCCKeySizeAES256, iv, plain, plain.count, cipher, cipher.count, &moved)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "AES-CBC-PKCS7")
        #expect(asset?.functions.contains(.encrypt) == true)
        #expect(asset?.providers.contains(Providers.commonCrypto) == true)
    }

    @Test func ccCryptAESECB() {
        let src = """
        import CommonCrypto
        CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, 16, nil, plain, plain.count, cipher, cipher.count, &moved)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "AES-ECB-NoPadding")
    }

    @Test func ccSHA256() {
        let src = """
        import CommonCrypto
        CC_SHA256(data, CC_LONG(data.count), &digest)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "SHA-256")
        #expect(asset?.functions.contains(.digest) == true)
    }

    @Test func ccSHA512() {
        let src = """
        import CommonCrypto
        CC_SHA512(data, CC_LONG(data.count), &digest)
        """
        let names = assetNames(src)
        #expect(names.contains("SHA-512"))
    }

    @Test func ccMD5() {
        let src = """
        import CommonCrypto
        CC_MD5(data, CC_LONG(data.count), &digest)
        """
        let names = assetNames(src)
        #expect(names.contains("MD5"))
    }

    @Test func ccHmacSHA256() {
        let src = """
        import CommonCrypto
        CCHmac(kCCHmacAlgSHA256, key, key.count, data, data.count, &mac)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "HMAC-SHA256")
        #expect(asset?.functions.contains(.tag) == true)
    }

    @Test func ccKeyDerivationPBKDF2() {
        let src = """
        import CommonCrypto
        CCKeyDerivationPBKDF(kCCPBKDF2, password, password.count, salt, salt.count, kCCPRFHmacAlgSHA256, 10000, &key, 32)
        """
        let names = assetNames(src)
        #expect(names.contains("PBKDF2-HMAC-SHA256"))
    }
}

// MARK: - Line numbers

@Suite struct LineNumberTests {
    @Test func lineNumberIsOneBased() {
        let src = """
        import CryptoKit

        let digest = SHA256.hash(data: data)
        """
        let asset = singleAsset(src)
        #expect(asset?.occurrences.first?.line == 3)
    }

    @Test func multipleOccurrencesDifferentLines() {
        let src = """
        import CryptoKit
        let d1 = SHA256.hash(data: a)
        let d2 = SHA256.hash(data: b)
        """
        let assets = detect(src).assets
        let occ = assets.flatMap { Array($0.occurrences) }
        let lines = Set(occ.compactMap(\.line))
        #expect(lines.contains(2))
        #expect(lines.contains(3))
    }
}

// MARK: - Review-probe behavior tests (Findings 2–11, 14)

@Suite struct ReviewFindingTests {
    // Finding 2: real SecKey RSA signature constant names
    @Test func secKeyMessagePKCS1v15SHA256() {
        let src = """
        import Security
        SecKeyCreateSignature(k, .rsaSignatureMessagePKCS1v15SHA256, d, nil)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "RSASSA-PKCS1-v1_5-SHA256")
        #expect(asset?.functions.contains(.sign) == true)
    }

    @Test func secKeyMessagePKCS1v15SHA1() {
        let src = """
        import Security
        SecKeyCreateSignature(k, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA1, d, nil)
        """
        let names = assetNames(src)
        #expect(names.contains("RSASSA-PKCS1-v1_5-SHA1"))
    }

    @Test func secKeyMessagePSSSHA256() {
        let src = """
        import Security
        SecKeyCreateSignature(k, kSecKeyAlgorithmRSASignatureMessagePSSSHA256, d, nil)
        """
        let asset = singleAsset(src)
        #expect(asset?.name == "RSASSA-PSS-SHA256")
    }

    @Test func secKeyDigestPKCS1v15SHA256() {
        let src = """
        import Security
        SecKeyCreateSignature(k, kSecKeyAlgorithmRSASignatureDigestPKCS1v15SHA256, d, nil)
        """
        let names = assetNames(src)
        #expect(names.contains("RSASSA-PKCS1-v1_5-SHA256"))
    }

    // Finding 3: kSecAttrKeyType as String: kSecAttrKeyTypeRSA pattern
    @Test func secKeyCreateRandomKeyWithAsStringCast() {
        let src = """
        import Security
        let k = SecKeyCreateRandomKey([kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048] as CFDictionary, nil)
        """
        let names = assetNames(src)
        #expect(names.contains("RSA-2048"))
    }

    // Finding 4: CCCrypt/CCHmac with type-conversion wrappers
    @Test func ccCryptWrappedAlgorithm() {
        let src = """
        import CommonCrypto
        CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), k, kl, iv, i, il, o, ol, &n)
        """
        let names = assetNames(src)
        #expect(names.contains("AES-CBC-PKCS7"))
    }

    @Test func ccHmacWrappedAlgorithm() {
        let src = """
        import CommonCrypto
        CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256), k, kl, d, dl, &m)
        """
        let names = assetNames(src)
        #expect(names.contains("HMAC-SHA256"))
    }

    // Finding 5: kCCOptionECBMode | kCCOptionPKCS7Padding → ECB, not CBC
    @Test func ccCryptECBOrPKCS7IsECB() {
        let src = """
        import CommonCrypto
        CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode | kCCOptionPKCS7Padding, k, kl, nil, i, il, o, ol, &n)
        """
        let names = assetNames(src)
        #expect(names.contains("AES-ECB-PKCS7"))
        #expect(!names.contains("AES-CBC"))
    }

    // Finding 6: kCCAlgorithmAES128 == kCCAlgorithmAES (block size, not key size)
    @Test func kCCAlgorithmAES128IsSameAsAES() {
        let src = """
        import CommonCrypto
        CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, k, kl, iv, i, il, o, ol, &n)
        CCCrypt(kCCEncrypt, kCCAlgorithmAES128, 0, k, kl, iv, i, il, o, ol, &n)
        """
        // Both should produce the same asset name; one merged occurrence
        let names = assetNames(src)
        #expect(names.contains("AES-CBC-NoPadding"))
        #expect(!names.contains("AES-128-CBC"))
    }

    // Finding 7: HMAC<Insecure.SHA1> in expressions → HMAC-SHA1 (not plain HMAC)
    @Test func hmacInsecureSHA1Expression() {
        let src = """
        import CryptoKit
        let a = HMAC<Insecure.SHA1>.authenticationCode(for: d, using: k)
        """
        let names = assetNames(src)
        #expect(names.contains("HMAC-SHA1"))
        #expect(!names.contains("HMAC"))
    }

    @Test func hmacQualifiedModuleExpression() {
        let src = """
        import CryptoKit
        let b: HMAC<Insecure.SHA1>.MAC = try HMAC<Insecure.SHA1>.authenticationCode(for: d, using: k)
        """
        let names = assetNames(src)
        #expect(names.contains("HMAC-SHA1"))
    }

    // Finding 8: real HPKE ciphersuite constant names
    @Test func hpkeCurve25519ChachaPoly() {
        let src = """
        import CryptoKit
        var s = try HPKE.Sender(recipientKey: pk, ciphersuite: .Curve25519_SHA256_ChachaPoly, info: i)
        """
        let names = assetNames(src)
        #expect(names.contains("HPKE-Curve25519-SHA256-ChachaPoly"))
    }

    // Finding 9: SHA3 available in CryptoKit (not just Crypto/CryptoExtras)
    @Test func sha3_256FromCryptoKit() {
        let src = """
        import CryptoKit
        let h = SHA3_256.hash(data: d)
        """
        let names = assetNames(src)
        #expect(names.contains("SHA3-256"))
    }

    // Finding 10: AES.KeyWrap is distinct from AES-GCM / plain AES
    @Test func aesKeyWrapDistinctFromAES() {
        let src = """
        import CryptoKit
        let w = try AES.KeyWrap.wrap(k, using: kek)
        let x = try AES.GCM.seal(msg, using: key)
        """
        let names = assetNames(src)
        #expect(names.contains("AES-KW"))
        #expect(names.contains("AES-GCM"))
        // AES-KW must be distinct from AES-GCM
        #expect(!names.contains("AES"))
    }

    // Finding 11: EC key type (kSecAttrKeyTypeECSECPrimeRandom) → EC key, not ECDSA
    @Test func secKeyTypeECSECPrimeRandomIsECKey() {
        let src = """
        import Security
        let key = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256] as CFDictionary, nil)
        """
        let names = assetNames(src)
        #expect(names.contains("EC-P256"))
        #expect(!names.contains("ECDSA"))
    }

    // Finding 14: Optional<P256.Signing.PrivateKey> → still detects ECDSA-P256
    @Test func optionalGenericArgIsDetected() {
        let src = """
        import CryptoKit
        var k: Optional<P256.Signing.PrivateKey> = nil
        """
        let names = assetNames(src)
        #expect(names.contains("ECDSA-P256"))
    }
}

// MARK: - Non-UTF8 input

@Suite struct InputHandlingTests {
    @Test func nonUTF8BytesDoNotHideTheRestOfTheFile() {
        var data = Data("// ".utf8)
        data.append(contentsOf: [0xFF, 0xFE])
        data.append(Data("\nimport CryptoKit\nlet d = SHA256.hash(data: x)\n".utf8))
        let result = SwiftCryptoDetector().detect(InputFile(path: RelativePath("latin1.swift"), data: data))
        #expect(result.assets.map(\.name).contains("SHA-256"))
    }

    @Test func emptFileReturnsEmpty() {
        let file = InputFile(path: RelativePath("empty.swift"), data: Data())
        let result = SwiftCryptoDetector().detect(file)
        #expect(result.assets.isEmpty)
    }
    @Test func wrappedOptionSetStillShowsECB() {
        let src = """
        import CommonCrypto
        CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding), k, n, nil, d, n, o, n, &m)
        """
        #expect(assetNames(src).contains { $0.hasPrefix("AES-ECB") })
    }

    @Test func deprecatedECKeyTypeIsTheSameKey() {
        let src = """
        import Security
        let key = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeEC, kSecAttrKeySizeInBits: 256] as CFDictionary, nil)
        """
        #expect(assetNames(src).contains("EC-P256"))
    }

    @Test(arguments: [
        ("kCCOptionPKCS7Padding", "AES-CBC-PKCS7"),
        ("kCCOptionECBMode | kCCOptionPKCS7Padding", "AES-ECB-PKCS7"),
        ("CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode)", "AES-ECB-PKCS7"),
        ("0", "AES-CBC-NoPadding"),
        ("kCCOptionECBMode", "AES-ECB-NoPadding"),
        ("options", "AES"),
    ])
    func ccCryptOptionsDecideModeAndPadding(options: String, expected: String) {
        let src = """
        import CommonCrypto
        CCCrypt(kCCEncrypt, kCCAlgorithmAES, \(options), k, kl, iv, i, il, o, ol, &n)
        """
        #expect(assetNames(src) == [expected])
    }

}
