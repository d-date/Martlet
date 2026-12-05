import MartletCatalogers
import MartletModel

// Token rules for Python standard library (hashlib, hmac, secrets, ssl)
// and the `cryptography` package.

let pythonRules: [TokenRule] = pythonStdlibRules + pythonCryptographyRules

private func py(_ spec: AlgorithmSpec, _ fns: Set<CryptoFunction>, _ l: Int, _ p: RelativePath, _ sym: String, _ prov: CryptoProvider) -> CryptoDetection {
  CryptoDetection(assets: [spec.asset(fns, at: occ(p, l, sym), provider: prov)])
}
private func rule(_ pattern: [PatternElement], _ build: @escaping @Sendable ([String], Int, RelativePath) -> CryptoDetection) -> TokenRule {
  TokenRule(pattern: pattern, build: build)
}

// MARK: - Standard library

private let pythonStdlibRules: [TokenRule] = hashlibRules + hmacPyRules + secretsRules + sslRules

private let hashlibRules: [TokenRule] = [
  // hashlib.sha256() / hashlib.sha512() etc.
  rule([.id("hashlib"), .punct("."), .captureId, .punct("(")]) { caps, l, p in
    guard let name = caps.first, let hash = pyHashFromName(name) else { return CryptoDetection() }
    return py(Algorithms.hash(hash), [.digest], l, p, "hashlib.\(name)()", Providers.pythonStandardLibrary)
  },

  // hashlib.new("sha256")
  rule([.id("hashlib"), .punct("."), .id("new"), .punct("("), .captureString]) { caps, l, p in
    guard let name = caps.first, let hash = pyHashFromName(name) else { return CryptoDetection() }
    return py(Algorithms.hash(hash), [.digest], l, p, "hashlib.new(\"\(name)\")", Providers.pythonStandardLibrary)
  },

  // hashlib.pbkdf2_hmac("sha256", password, salt, iterations)
  rule([.id("hashlib"), .punct("."), .id("pbkdf2_hmac"), .punct("("), .captureString]) { caps, l, p in
    let hash = caps.first.flatMap(pyHashFromName)
    return py(Algorithms.pbkdf2(hash), [.keyderive], l, p, "hashlib.pbkdf2_hmac(\"\(caps.first ?? "")\")", Providers.pythonStandardLibrary)
  },
  // hashlib.scrypt(...)
  rule([.id("hashlib"), .punct("."), .id("scrypt")]) { _, l, p in
    py(Algorithms.namedKDF("scrypt"), [.keyderive], l, p, "hashlib.scrypt(...)", Providers.pythonStandardLibrary)
  },
]

private let hmacPyRules: [TokenRule] = [
  // hmac.new(key, msg, hashlib.sha256)
  rule([.id("hmac"), .punct("."), .id("new"), .punct("("), .any, .punct(","), .any, .punct(","), .id("hashlib"), .punct("."), .captureId]) { caps, l, p in
    let hash = caps.first.flatMap(pyHashFromName)
    return py(Algorithms.hmac(hash), [.tag], l, p, "hmac.new(..., hashlib.\(caps.first ?? ""))", Providers.pythonStandardLibrary)
  },
  // hmac.new(key, digestmod=hashlib.sha256)
  rule([.id("hmac"), .punct("."), .id("new")]) { _, l, p in
    py(Algorithms.hmac(), [.tag], l, p, "hmac.new(...)", Providers.pythonStandardLibrary)
  },
  // hmac.digest(key, msg, 'sha256')
  rule([.id("hmac"), .punct("."), .id("digest"), .punct("("), .any, .punct(","), .any, .punct(","), .captureString]) { caps, l, p in
    let hash = caps.first.flatMap(pyHashFromName)
    return py(Algorithms.hmac(hash), [.tag], l, p, "hmac.digest(..., \"\(caps.first ?? "")\")", Providers.pythonStandardLibrary)
  },
]

private let secretsRules: [TokenRule] = [
  rule([.id("secrets"), .punct("."), .id("token_bytes")]) { _, l, p in
    py(Algorithms.systemRandom, [.generate], l, p, "secrets.token_bytes()", Providers.pythonStandardLibrary)
  },
  rule([.id("secrets"), .punct("."), .id("token_hex")]) { _, l, p in
    py(Algorithms.systemRandom, [.generate], l, p, "secrets.token_hex()", Providers.pythonStandardLibrary)
  },
  rule([.id("secrets"), .punct("."), .id("token_urlsafe")]) { _, l, p in
    py(Algorithms.systemRandom, [.generate], l, p, "secrets.token_urlsafe()", Providers.pythonStandardLibrary)
  },
  rule([.id("secrets"), .punct("."), .id("randbits")]) { _, l, p in
    py(Algorithms.systemRandom, [.generate], l, p, "secrets.randbits()", Providers.pythonStandardLibrary)
  },
]

private let sslRules: [TokenRule] = [
  rule([.id("ssl"), .punct("."), .id("PROTOCOL_TLS_CLIENT")]) { _, l, p in
    let (id, n, k) = Protocols.tls()
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "ssl.PROTOCOL_TLS_CLIENT")], providers: [Providers.pythonStandardLibrary])])
  },
  rule([.id("ssl"), .punct("."), .id("PROTOCOL_TLS_SERVER")]) { _, l, p in
    let (id, n, k) = Protocols.tls()
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "ssl.PROTOCOL_TLS_SERVER")], providers: [Providers.pythonStandardLibrary])])
  },
  rule([.id("ssl"), .punct("."), .id("PROTOCOL_TLSv1_2")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.2")
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "ssl.PROTOCOL_TLSv1_2")], providers: [Providers.pythonStandardLibrary])])
  },
  rule([.id("ssl"), .punct("."), .id("TLSVersion"), .punct("."), .captureId]) { caps, l, p in
    let version = tlsVersionFromPy(caps.first)
    let (id, n, k) = Protocols.tls(version: version)
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "ssl.TLSVersion.\(caps.first ?? ""))")], providers: [Providers.pythonStandardLibrary])])
  },
]

// MARK: - cryptography package

private let pythonCryptographyRules: [TokenRule] = cryptoAlgRules + cryptoModeRules + cryptoHashRules + cryptoAEADRules + cryptoKeyRules + cryptoKDFRules

private let cryptoAlgRules: [TokenRule] = [
  // algorithms.AES(key), algorithms.AES128(key)
  rule([.id("algorithms"), .punct("."), .id("AES"), .punct("(")]) { _, l, p in
    py(Algorithms.aes(), [.encrypt, .decrypt], l, p, "algorithms.AES(...)", Providers.pythonCryptography)
  },
  rule([.id("algorithms"), .punct("."), .id("TripleDES")]) { _, l, p in
    py(Algorithms.tripleDES(), [.encrypt, .decrypt], l, p, "algorithms.TripleDES(...)", Providers.pythonCryptography)
  },
  rule([.id("algorithms"), .punct("."), .id("ChaCha20")]) { _, l, p in
    py(Algorithms.chaCha20, [.encrypt, .decrypt], l, p, "algorithms.ChaCha20(...)", Providers.pythonCryptography)
  },
  rule([.id("algorithms"), .punct("."), .id("SM4")]) { _, l, p in
    py(Algorithms.otherCipher("SM4"), [.encrypt, .decrypt], l, p, "algorithms.SM4(...)", Providers.pythonCryptography)
  },
  rule([.id("algorithms"), .punct("."), .id("Camellia")]) { _, l, p in
    py(Algorithms.otherCipher("Camellia"), [.encrypt, .decrypt], l, p, "algorithms.Camellia(...)", Providers.pythonCryptography)
  },
]

// A mode names no cipher; the algorithms.* rule names it when it is visible.
private let cryptoModeRules: [TokenRule] = [
  rule([.id("modes"), .punct("."), .id("GCM")]) { _, l, p in
    py(Algorithms.unspecified(.ae, mode: .gcm), [.encrypt, .decrypt], l, p, "modes.GCM(...)", Providers.pythonCryptography)
  },
  rule([.id("modes"), .punct("."), .id("CBC")]) { _, l, p in
    py(Algorithms.unspecified(.blockCipher, mode: .cbc), [.encrypt, .decrypt], l, p, "modes.CBC(...)", Providers.pythonCryptography)
  },
  rule([.id("modes"), .punct("."), .id("ECB")]) { _, l, p in
    py(Algorithms.unspecified(.blockCipher, mode: .ecb), [.encrypt, .decrypt], l, p, "modes.ECB()", Providers.pythonCryptography)
  },
  rule([.id("modes"), .punct("."), .id("CTR")]) { _, l, p in
    py(Algorithms.unspecified(.blockCipher, mode: .ctr), [.encrypt, .decrypt], l, p, "modes.CTR(...)", Providers.pythonCryptography)
  },
]

private let cryptoHashRules: [TokenRule] = [
  // hashes.SHA256() etc. — class names are uppercase like SHA256, SHA512
  rule([.id("hashes"), .punct("."), .captureId, .punct("(")]) { caps, l, p in
    guard let name = caps.first, let hash = pyHashClassFromName(name) else { return CryptoDetection() }
    return py(Algorithms.hash(hash), [.digest], l, p, "hashes.\(name)()", Providers.pythonCryptography)
  },
  // padding.OAEP(..., algorithm=hashes.SHA256())
  rule([.id("padding"), .punct("."), .id("OAEP")]) { _, l, p in
    py(Algorithms.rsaEncryption(padding: .oaep), [.encrypt, .decrypt], l, p, "padding.OAEP(...)", Providers.pythonCryptography)
  },
  // PKCS1v15 pads both sign() and encrypt(); which call it is passed to is not visible here.
  rule([.id("padding"), .punct("."), .id("PKCS1v15")]) { _, l, p in
    py(Algorithms.rsa(), [], l, p, "padding.PKCS1v15()", Providers.pythonCryptography)
  },
  rule([.id("padding"), .punct("."), .id("PSS")]) { _, l, p in
    py(Algorithms.rsaSignature(pss: true), [.sign, .verify], l, p, "padding.PSS(...)", Providers.pythonCryptography)
  },
]

private let cryptoAEADRules: [TokenRule] = [
  rule([.id("AESGCM"), .punct("(")]) { _, l, p in
    py(Algorithms.aes(mode: .gcm), [.encrypt, .decrypt], l, p, "AESGCM(...)", Providers.pythonCryptography)
  },
  rule([.id("ChaCha20Poly1305"), .punct("(")]) { _, l, p in
    py(Algorithms.chaCha20Poly1305, [.encrypt, .decrypt], l, p, "ChaCha20Poly1305(...)", Providers.pythonCryptography)
  },
]

private let cryptoKeyRules: [TokenRule] = [
  // rsa.generate_private_key(key_size=2048, ...)
  rule([.id("rsa"), .punct("."), .id("generate_private_key")]) { _, l, p in
    py(Algorithms.rsa(), [.keygen], l, p, "rsa.generate_private_key(...)", Providers.pythonCryptography)
  },
  // ec.generate_private_key(ec.SECP256R1(), ...)
  rule([.id("ec"), .punct("."), .id("generate_private_key"), .punct("("), .id("ec"), .punct("."), .captureId]) { caps, l, p in
    let curve = pyCurve(caps.first)
    return py(Algorithms.ecdsa(curve: curve), [.keygen], l, p, "ec.generate_private_key(ec.\(caps.first ?? ""))", Providers.pythonCryptography)
  },
  rule([.id("ec"), .punct("."), .captureId, .punct("(")]) { caps, l, p in
    guard let name = caps.first, let curve = pyCurve(name) else { return CryptoDetection() }
    return py(Algorithms.ecdsa(curve: curve), [.keygen], l, p, "ec.\(name)()", Providers.pythonCryptography)
  },
  rule([.id("ed25519"), .punct("."), .id("Ed25519PrivateKey"), .punct("."), .id("generate")]) { _, l, p in
    py(Algorithms.eddsa(curve: .ed25519), [.keygen], l, p, "ed25519.Ed25519PrivateKey.generate()", Providers.pythonCryptography)
  },
  rule([.id("Ed25519PrivateKey"), .punct("."), .id("generate")]) { _, l, p in
    py(Algorithms.eddsa(curve: .ed25519), [.keygen], l, p, "Ed25519PrivateKey.generate()", Providers.pythonCryptography)
  },
  rule([.id("X25519PrivateKey"), .punct("."), .id("generate")]) { _, l, p in
    py(Algorithms.ecdh(curve: .x25519), [.keygen], l, p, "X25519PrivateKey.generate()", Providers.pythonCryptography)
  },
]

private let cryptoKDFRules: [TokenRule] = [
  // HKDF(algorithm=hashes.SHA256(), ...)
  rule([.id("HKDF"), .punct("(")]) { _, l, p in
    py(Algorithms.hkdf(), [.keyderive], l, p, "HKDF(...)", Providers.pythonCryptography)
  },
  // PBKDF2HMAC(algorithm=hashes.SHA256(), ...)
  rule([.id("PBKDF2HMAC"), .punct("(")]) { _, l, p in
    py(Algorithms.pbkdf2(), [.keyderive], l, p, "PBKDF2HMAC(...)", Providers.pythonCryptography)
  },
  rule([.id("Scrypt"), .punct("(")]) { _, l, p in
    py(Algorithms.namedKDF("scrypt"), [.keyderive], l, p, "Scrypt(...)", Providers.pythonCryptography)
  },
]

// MARK: - Helpers

private func pyHashFromName(_ name: String) -> HashAlgorithm? {
  let compact = name.lowercased().replacingOccurrences(of: "-", with: "").replacingOccurrences(of: "_", with: "")
  switch compact {
  case "md5": return .md5
  case "sha1", "sha": return .sha1
  case "sha224": return .sha224
  case "sha256": return .sha256
  case "sha384": return .sha384
  case "sha512": return .sha512
  case "sha3256": return .sha3_256
  case "sha3384": return .sha3_384
  case "sha3512": return .sha3_512
  case "shake128": return .shake128
  case "shake256": return .shake256
  default: return nil
  }
}

private func pyCurve(_ name: String?) -> EllipticCurve? {
  switch name {
  case "SECP256R1", "secp256r1": return .p256
  case "SECP384R1", "secp384r1": return .p384
  case "SECP521R1", "secp521r1": return .p521
  case "SECP256K1", "secp256k1": return .secp256k1
  default: return nil
  }
}

// cryptography package hash class names (uppercase identifiers like SHA256, SHA3_256)
private func pyHashClassFromName(_ name: String) -> HashAlgorithm? {
  switch name {
  case "MD5": return .md5
  case "SHA1": return .sha1
  case "SHA224": return .sha224
  case "SHA256": return .sha256
  case "SHA384": return .sha384
  case "SHA512": return .sha512
  case "SHA3_256": return .sha3_256
  case "SHA3_384": return .sha3_384
  case "SHA3_512": return .sha3_512
  case "SHAKE128": return .shake128
  case "SHAKE256": return .shake256
  default: return pyHashFromName(name)  // fall through to lowercase matcher
  }
}

private func tlsVersionFromPy(_ name: String?) -> String? {
  switch name {
  case "TLSv1": return "1.0"
  case "TLSv1_1": return "1.1"
  case "TLSv1_2": return "1.2"
  case "TLSv1_3": return "1.3"
  default: return nil
  }
}
