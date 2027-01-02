@testable import MartletCrypto
import MartletModel
import Testing

@Suite struct TokenJCAParserTests {

  // MARK: - canonicalDigest

  @Test func digestNames() {
    #expect(canonicalDigest("SHA-256") == .sha256)
    #expect(canonicalDigest("SHA256") == .sha256)
    #expect(canonicalDigest("sha256") == .sha256)
    #expect(canonicalDigest("SHA-512") == .sha512)
    #expect(canonicalDigest("SHA-1") == .sha1)
    #expect(canonicalDigest("SHA1") == .sha1)
    #expect(canonicalDigest("SHA") == .sha1)
    #expect(canonicalDigest("MD5") == .md5)
    #expect(canonicalDigest("md5") == .md5)
    #expect(canonicalDigest("SHA3-256") == .sha3_256)
    #expect(canonicalDigest("SHA-224") == .sha224)
    #expect(canonicalDigest("unknown") == nil)
  }

  // MARK: - Cipher transformation parser

  @Test func cipherAESGCM() {
    guard case .algorithm(let spec, let fns) = parseJCA("AES/GCM/NoPadding", factory: "Cipher") else {
      Issue.record("Expected algorithm result")
      return
    }
    #expect(spec.name == "AES-GCM")
    #expect(fns.contains(.encrypt))
    #expect(fns.contains(.decrypt))
  }

  @Test func cipherAESCBCPKCS5() {
    guard case .algorithm(let spec, _) = parseJCA("AES/CBC/PKCS5Padding", factory: "Cipher") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "AES-CBC-PKCS5")
    #expect(spec.properties.padding == .pkcs5)
  }

  @Test func cipherRSAOAEP() {
    guard case .algorithm(let spec, _) = parseJCA("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", factory: "Cipher") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "RSAES-OAEP-SHA256")
  }

  @Test func cipherTripleDES() {
    guard case .algorithm(let spec, _) = parseJCA("DESede/CBC/PKCS5Padding", factory: "Cipher") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name.hasPrefix("3DES"))
  }

  @Test func cipherChaCha20() {
    guard case .algorithm(let spec, _) = parseJCA("ChaCha20-Poly1305", factory: "Cipher") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "ChaCha20-Poly1305")
  }

  @Test func cipherPlainChaCha20IsNotPoly1305() {
    guard case .algorithm(let spec, _) = parseJCA("ChaCha20", factory: "Cipher") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "ChaCha20")
    guard case .algorithm(let kg, _) = parseJCA("ChaCha20", factory: "KeyGenerator") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(kg.name == "ChaCha20")
  }

  @Test func cipherPKCS7PaddingIsPreserved() {
    guard case .algorithm(let spec, _) = parseJCA("AES/CBC/PKCS7Padding", factory: "Cipher") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "AES-CBC-PKCS7")
  }

  // MARK: - MessageDigest

  @Test func messageDigestSHA256() {
    guard case .algorithm(let spec, let fns) = parseJCA("SHA-256", factory: "MessageDigest") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "SHA-256")
    #expect(fns.contains(.digest))
  }

  @Test func messageDigestMD5() {
    guard case .algorithm(let spec, _) = parseJCA("MD5", factory: "MessageDigest") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "MD5")
  }

  // MARK: - Mac

  @Test func macHmacSHA256() {
    guard case .algorithm(let spec, let fns) = parseJCA("HmacSHA256", factory: "Mac") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "HMAC-SHA256")
    #expect(fns.contains(.tag))
  }

  @Test func macHmacSHA512() {
    guard case .algorithm(let spec, _) = parseJCA("HmacSHA512", factory: "Mac") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "HMAC-SHA512")
  }

  // MARK: - Signature

  @Test func signatureSHA256withRSA() {
    guard case .algorithm(let spec, let fns) = parseJCA("SHA256withRSA", factory: "Signature") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "RSASSA-PKCS1-v1_5-SHA256")
    #expect(fns.contains(.sign))
    #expect(fns.contains(.verify))
  }

  @Test func signatureSHA256withECDSA() {
    guard case .algorithm(let spec, _) = parseJCA("SHA256withECDSA", factory: "Signature") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "ECDSA-SHA256")
  }

  @Test func signatureRSASSAPSS() {
    guard case .algorithm(let spec, _) = parseJCA("RSASSA-PSS", factory: "Signature") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "RSASSA-PSS")
    #expect(spec.properties.padding == .other)
  }

  // MARK: - KeyPairGenerator

  @Test func kpgRSA() {
    guard case .algorithm(let spec, let fns) = parseJCA("RSA", factory: "KeyPairGenerator") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name.hasPrefix("RSA"))
    #expect(fns.contains(.keygen))
  }

  @Test func kpgEC() {
    guard case .algorithm(let spec, _) = parseJCA("EC", factory: "KeyPairGenerator") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "EC")
  }

  // MARK: - SSLContext

  @Test func sslContextTLS13() {
    guard case .proto(_, let name, _) = parseJCA("TLSv1.3", factory: "SSLContext") else {
      Issue.record("Expected protocol result"); return
    }
    #expect(name == "TLSv1.3")
  }

  @Test func sslContextTLS() {
    guard case .proto(_, let name, _) = parseJCA("TLS", factory: "SSLContext") else {
      Issue.record("Expected protocol result"); return
    }
    #expect(name == "TLS")
  }

  // MARK: - SecretKeyFactory

  @Test func secretKeyFactoryPBKDF2SHA256() {
    guard case .algorithm(let spec, let fns) = parseJCA("PBKDF2WithHmacSHA256", factory: "SecretKeyFactory") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "PBKDF2-HMAC-SHA256")
    #expect(fns.contains(.keyderive))
  }

  // MARK: - parseSignatureName (exported for direct testing)

  @Test func signatureNameEd25519() {
    let spec = parseSignatureName("Ed25519")
    #expect(spec?.name == "Ed25519")
  }

  @Test func signatureNameNoneWithECDSA() {
    let spec = parseSignatureName("NONEwithECDSA")
    #expect(spec?.name.hasPrefix("ECDSA") == true)
  }

  @Test func kemNamesAreEncapsulation() {
    guard case .algorithm(let spec, let fns) = parseJCA("ML-KEM-768", factory: "KEM") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "ML-KEM-768")
    #expect(fns == [.encapsulate, .decapsulate])
  }

  @Test func keyPairGeneratorNamesPostQuantumWithoutGuessingTheSet() {
    guard case .algorithm(let spec, let fns) = parseJCA("ML-KEM", factory: "KeyPairGenerator") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "ML-KEM")
    #expect(spec.properties.nistQuantumSecurityLevel == nil)
    #expect(spec.oid == nil)
    #expect(fns == [.keygen])
  }

  @Test func signatureNamesMLDSA() {
    guard case .algorithm(let spec, let fns) = parseJCA("ML-DSA-65", factory: "Signature") else {
      Issue.record("Expected algorithm result"); return
    }
    #expect(spec.name == "ML-DSA-65")
    #expect(fns == [.sign, .verify])
  }
}
