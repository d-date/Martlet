import MartletModel

// JCA transformation and algorithm name parser.
// Handles: Cipher ("AES/GCM/NoPadding"), MessageDigest ("SHA-256"), Mac ("HmacSHA256"),
// Signature ("SHA256withRSA"), KeyPairGenerator ("RSA", "EC"), KeyGenerator ("AES"),
// SSLContext ("TLSv1.3"), SecretKeyFactory ("PBKDF2WithHmacSHA256"), KeyAgreement ("ECDH").

enum JCAResult {
  case algorithm(AlgorithmSpec, Set<CryptoFunction>)
  case proto(id: CryptoAssetID, name: String, kind: CryptoAssetKind)
}

func parseJCA(_ raw: String, factory: String) -> JCAResult? {
  let name = raw.trimmingCharacters(in: .whitespaces)
  switch factory {
  case "Cipher":
    return parseCipherTransformation(name)
  case "MessageDigest":
    return parseDigestName(name).map { .algorithm($0, [.digest]) }
  case "Mac":
    return parseMacName(name).map { .algorithm($0, [.tag]) }
  case "Signature":
    return (parseSignatureName(name) ?? Algorithms.postQuantum(named: name)).map { .algorithm($0, [.sign, .verify]) }
  case "KEM":
    return Algorithms.postQuantum(named: name).map { .algorithm($0, [.encapsulate, .decapsulate]) }
  case "KeyPairGenerator":
    return parseKeyPairGenName(name)
  case "KeyGenerator":
    return parseKeyGenName(name).map { .algorithm($0, [.keygen]) }
  case "SSLContext":
    return parseSSLContextName(name)
  case "SecretKeyFactory":
    return parseSecretKeyFactoryName(name).map { .algorithm($0, [.keyderive]) }
  case "KeyAgreement":
    return parseKeyAgreementName(name).map { .algorithm($0, [.generate]) }
  default:
    return nil
  }
}

// MARK: - Per-factory parsers

private func parseCipherTransformation(_ name: String) -> JCAResult? {
  let parts = name.split(separator: "/").map { $0.trimmingCharacters(in: .whitespaces) }
  guard let alg = parts.first else { return nil }
  let mode: CryptoMode? = parts.count > 1 ? parseCipherMode(parts[1]) : nil
  let padding: CryptoPadding? = parts.count > 2 ? parsePadding(parts[2]) : nil

  let upper = alg.uppercased()
  if upper == "AES" {
    let spec = Algorithms.aes(mode: mode, padding: padding)
    return .algorithm(spec, [.encrypt, .decrypt])
  }
  if upper.hasPrefix("RSA") {
    // RSA/ECB/OAEPWithSHA-256AndMGF1Padding
    if let p = padding {
      if p == .oaep {
        let hash = oaepHash(parts.count > 2 ? parts[2] : "")
        return .algorithm(Algorithms.rsaEncryption(padding: .oaep, hash: hash), [.encrypt, .decrypt])
      }
      return .algorithm(Algorithms.rsaEncryption(padding: p), [.encrypt, .decrypt])
    }
    return .algorithm(Algorithms.rsa(), [.encrypt, .decrypt])
  }
  if upper == "DESEDE" || upper == "3DES" || upper == "TRIPLEDES" {
    return .algorithm(Algorithms.tripleDES(mode: mode, padding: padding), [.encrypt, .decrypt])
  }
  if upper == "DES" {
    return .algorithm(Algorithms.des(mode: mode, padding: padding), [.encrypt, .decrypt])
  }
  if upper == "CHACHA20" {
    return .algorithm(Algorithms.chaCha20, [.encrypt, .decrypt])
  }
  if upper == "CHACHA20-POLY1305" {
    return .algorithm(Algorithms.chaCha20Poly1305, [.encrypt, .decrypt])
  }
  if upper == "RC4" || upper == "ARCFOUR" {
    return .algorithm(Algorithms.rc4, [.encrypt, .decrypt])
  }
  return nil
}

private func parseCipherMode(_ s: String) -> CryptoMode? {
  switch s.uppercased() {
  case "GCM": return .gcm
  case "CBC": return .cbc
  case "ECB": return .ecb
  case "CTR": return .ctr
  case "CCM": return .ccm
  case "CFB": return .cfb
  case "OFB": return .ofb
  default: return nil
  }
}

private func parsePadding(_ s: String) -> CryptoPadding? {
  let upper = s.uppercased()
  if upper == "NOPADDING" || upper == "NONE" { return .raw }
  if upper == "PKCS5PADDING" { return .pkcs5 }
  if upper == "PKCS7PADDING" { return .pkcs7 }
  if upper.contains("OAEP") { return .oaep }
  if upper == "PKCS1PADDING" { return .pkcs1v15 }
  return nil
}

private func oaepHash(_ padding: String) -> HashAlgorithm? {
  // "OAEPWithSHA-256AndMGF1Padding" or "OAEPWithSHA-512AndMGF1Padding"
  let upper = padding.uppercased()
  if upper.contains("SHA-512") || upper.contains("SHA512") { return .sha512 }
  if upper.contains("SHA-384") || upper.contains("SHA384") { return .sha384 }
  if upper.contains("SHA-256") || upper.contains("SHA256") { return .sha256 }
  if upper.contains("SHA-224") || upper.contains("SHA224") { return .sha224 }
  if upper.contains("SHA-1") || upper.contains("SHA1") { return .sha1 }
  return nil
}

func parseDigestName(_ name: String) -> AlgorithmSpec? {
  switch canonicalDigest(name) {
  case let h?: return Algorithms.hash(h)
  default: return nil
  }
}

// Exported for direct testing.
func canonicalDigest(_ name: String) -> HashAlgorithm? {
  switch name.replacingOccurrences(of: "-", with: "").uppercased() {
  case "MD5": return .md5
  case "SHA1", "SHA": return .sha1
  case "SHA224": return .sha224
  case "SHA256": return .sha256
  case "SHA384": return .sha384
  case "SHA512": return .sha512
  case "SHA3224", "SHA3-224": return nil // no SHA3-224 in HashAlgorithm
  case "SHA3256", "SHA3-256": return .sha3_256
  case "SHA3384", "SHA3-384": return .sha3_384
  case "SHA3512", "SHA3-512": return .sha3_512
  default: return nil
  }
}

private func parseMacName(_ name: String) -> AlgorithmSpec? {
  let upper = name.uppercased()
  // HmacSHA256, HmacSHA512, etc.
  if upper.hasPrefix("HMAC") {
    let hashPart = String(upper.dropFirst(4))
    let hash = canonicalDigest(hashPart)
    return Algorithms.hmac(hash)
  }
  if upper.hasPrefix("HMACWITH") {
    let hashPart = String(upper.dropFirst(8))
    let hash = canonicalDigest(hashPart)
    return Algorithms.hmac(hash)
  }
  return nil
}

func parseSignatureName(_ name: String) -> AlgorithmSpec? {
  let upper = name.uppercased()
  // SHA256withRSA, SHA256withECDSA, etc.
  if let withRange = upper.range(of: "WITH") {
    let hashPart = String(upper[..<withRange.lowerBound])
    let algPart = String(upper[withRange.upperBound...])
    let hash = canonicalDigest(hashPart)
    if algPart == "RSA" {
      return Algorithms.rsaSignature(pss: false, hash: hash)
    }
    if algPart == "ECDSA" || algPart == "EC" {
      return Algorithms.ecdsa(hash: hash)
    }
    if algPart == "EDDSA" || algPart == "ED25519" {
      return Algorithms.eddsa(curve: .ed25519)
    }
    return nil
  }
  // RSASSA-PSS or RSAPSS
  if upper == "RSASSA-PSS" || upper == "RSAPSS" || upper == "PS256" || upper == "PS384" || upper == "PS512" {
    let hash: HashAlgorithm? = upper == "PS256" ? .sha256 : upper == "PS384" ? .sha384 : upper == "PS512" ? .sha512 : nil
    return Algorithms.rsaSignature(pss: true, hash: hash)
  }
  // NONEwithECDSA, NONEwithRSA
  if upper == "NONEWITHRSA" { return Algorithms.rsaSignature(pss: false) }
  if upper == "NONEWITHECDSA" { return Algorithms.ecdsa() }
  // Bare algorithm names
  if upper == "ED25519" { return Algorithms.eddsa(curve: .ed25519) }
  if upper == "ED448" { return Algorithms.eddsa(curve: .ed448) }
  return nil
}

private func parseKeyPairGenName(_ name: String) -> JCAResult? {
  let upper = name.uppercased()
  switch upper {
  case "RSA": return .algorithm(Algorithms.rsa(), [.keygen])
  // "EC" makes a key for either ECDSA or ECDH
  case "EC": return .algorithm(Algorithms.ecKey(), [.keygen])
  case "ECDSA": return .algorithm(Algorithms.ecdsa(), [.keygen])
  // ECDH is key agreement, not a signature algorithm
  case "ECDH": return .algorithm(Algorithms.ecdh(), [.keygen])
  case "DSA": return nil // not in Algorithms
  case "ED25519": return .algorithm(Algorithms.eddsa(curve: .ed25519), [.keygen])
  case "X25519": return .algorithm(Algorithms.ecdh(curve: .x25519), [.keygen])
  default: return Algorithms.postQuantum(named: name).map { .algorithm($0, [.keygen]) }
  }
}

private func parseKeyGenName(_ name: String) -> AlgorithmSpec? {
  let upper = name.uppercased()
  switch upper {
  case "AES": return Algorithms.aes()
  case "DESEDE", "3DES": return Algorithms.tripleDES()
  case "DES": return Algorithms.des()
  case "CHACHA20": return Algorithms.chaCha20
  case "CHACHA20-POLY1305": return Algorithms.chaCha20Poly1305
  default: return nil
  }
}

private func parseSSLContextName(_ name: String) -> JCAResult? {
  let upper = name.uppercased()
  if upper == "SSL" || upper.hasPrefix("SSLV") {
    // SSLv3 uses its own name to avoid being confused with TLS; closest CycloneDX type is `tls`
    let version = upper.hasPrefix("SSLV") ? String(name.dropFirst(4)) : nil
    let (id, n, kind) = Protocols.ssl(version: version)
    return .proto(id: id, name: n, kind: kind)
  }
  if upper.hasPrefix("TLS") {
    // "TLSv1.3", "TLS", "TLSv1.2", "TLSv1" (bare 1 → normalize to 1.0 to match Go VersionTLS10)
    let version: String?
    if upper == "TLS" {
      version = nil
    } else if upper.hasPrefix("TLSV") {
      let raw = String(name.dropFirst(4)) // drop "TLSv"
      version = normalizeTLSVersion(raw)
    } else {
      version = nil
    }
    let (id, n, kind) = Protocols.tls(version: version)
    return .proto(id: id, name: n, kind: kind)
  }
  return nil
}

// "1" → "1.0" so Java TLSv1 and Go VersionTLS10 produce the same asset id.
private func normalizeTLSVersion(_ v: String) -> String {
  v == "1" ? "1.0" : v
}

func parseSecretKeyFactoryName(_ name: String) -> AlgorithmSpec? {
  let upper = name.uppercased()
  if upper.hasPrefix("PBKDF2") {
    // PBKDF2WithHmacSHA256
    let hash: HashAlgorithm?
    if upper.contains("SHA512") { hash = .sha512 }
    else if upper.contains("SHA384") { hash = .sha384 }
    else if upper.contains("SHA256") { hash = .sha256 }
    else if upper.contains("SHA1") || upper.contains("SHA-1") { hash = .sha1 }
    else { hash = nil }
    return Algorithms.pbkdf2(hash)
  }
  if upper.hasPrefix("SCRYPT") { return Algorithms.namedKDF("scrypt") }
  if upper.hasPrefix("BCRYPT") { return Algorithms.namedKDF("bcrypt") }
  return nil
}

private func parseKeyAgreementName(_ name: String) -> AlgorithmSpec? {
  let upper = name.uppercased()
  switch upper {
  case "ECDH": return Algorithms.ecdh()
  case "X25519": return Algorithms.ecdh(curve: .x25519)
  case "X448": return Algorithms.ecdh(curve: .x448)
  case "DH", "DIFFIEHELLMAN": return nil
  default: return nil
  }
}
