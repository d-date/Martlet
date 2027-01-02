import MartletCatalogers
import MartletModel

// Token rules for Go crypto packages: crypto/*, golang.org/x/crypto/*.

let goRules: [TokenRule] = goStdlibRules + goXCryptoRules + goTLSRules

// MARK: - Standard library

private let goStdlibRules: [TokenRule] = [
  // aes.NewCipher(key) → AES (mode determined by cipher.*Encrypter call)
  rule([.id("aes"), .punct("."), .id("NewCipher")]) { _, l, p in
    asset(Algorithms.aes(), [.encrypt, .decrypt], l, p, "aes.NewCipher", Providers.goStandardLibrary)
  },

  // cipher.NewGCM(block) — the block cipher is not visible here; never assume AES
  rule([.id("cipher"), .punct("."), .id("NewGCM")]) { _, l, p in
    asset(Algorithms.unspecified(.ae, mode: .gcm), [.encrypt, .decrypt], l, p, "cipher.NewGCM", Providers.goStandardLibrary)
  },

  // cipher.NewCBCEncrypter / cipher.NewCBCDecrypter — block cipher unknown
  rule([.id("cipher"), .punct("."), .id("NewCBCEncrypter")]) { _, l, p in
    asset(Algorithms.unspecified(.blockCipher, mode: .cbc), [.encrypt], l, p, "cipher.NewCBCEncrypter", Providers.goStandardLibrary)
  },
  rule([.id("cipher"), .punct("."), .id("NewCBCDecrypter")]) { _, l, p in
    asset(Algorithms.unspecified(.blockCipher, mode: .cbc), [.decrypt], l, p, "cipher.NewCBCDecrypter", Providers.goStandardLibrary)
  },

  // cipher.NewCTR — block cipher unknown
  rule([.id("cipher"), .punct("."), .id("NewCTR")]) { _, l, p in
    asset(Algorithms.unspecified(.blockCipher, mode: .ctr), [.encrypt, .decrypt], l, p, "cipher.NewCTR", Providers.goStandardLibrary)
  },

  // des.NewTripleDESCipher(key) → 3DES
  rule([.id("des"), .punct("."), .id("NewTripleDESCipher")]) { _, l, p in
    asset(Algorithms.tripleDES(), [.encrypt, .decrypt], l, p, "des.NewTripleDESCipher", Providers.goStandardLibrary)
  },
  rule([.id("des"), .punct("."), .id("NewCipher")]) { _, l, p in
    asset(Algorithms.des(), [.encrypt, .decrypt], l, p, "des.NewCipher", Providers.goStandardLibrary)
  },

  // rc4.NewCipher(key) → RC4
  rule([.id("rc4"), .punct("."), .id("NewCipher")]) { _, l, p in
    asset(Algorithms.rc4, [.encrypt, .decrypt], l, p, "rc4.NewCipher", Providers.goStandardLibrary)
  },

  // Hash: md5.New, sha1.New, sha256.New, sha512.New, sha256.Sum256, sha512.Sum512
  rule([.id("md5"), .punct("."), .id("New")]) { _, l, p in
    asset(Algorithms.hash(.md5), [.digest], l, p, "md5.New", Providers.goStandardLibrary)
  },
  rule([.id("md5"), .punct("."), .id("Sum")]) { _, l, p in
    asset(Algorithms.hash(.md5), [.digest], l, p, "md5.Sum", Providers.goStandardLibrary)
  },
  rule([.id("sha1"), .punct("."), .id("New")]) { _, l, p in
    asset(Algorithms.hash(.sha1), [.digest], l, p, "sha1.New", Providers.goStandardLibrary)
  },
  rule([.id("sha1"), .punct("."), .id("Sum")]) { _, l, p in
    asset(Algorithms.hash(.sha1), [.digest], l, p, "sha1.Sum", Providers.goStandardLibrary)
  },
  rule([.id("sha256"), .punct("."), .id("New")]) { _, l, p in
    asset(Algorithms.hash(.sha256), [.digest], l, p, "sha256.New", Providers.goStandardLibrary)
  },
  rule([.id("sha256"), .punct("."), .id("Sum256")]) { _, l, p in
    asset(Algorithms.hash(.sha256), [.digest], l, p, "sha256.Sum256", Providers.goStandardLibrary)
  },
  rule([.id("sha256"), .punct("."), .id("Sum224")]) { _, l, p in
    asset(Algorithms.hash(.sha224), [.digest], l, p, "sha256.Sum224", Providers.goStandardLibrary)
  },
  rule([.id("sha512"), .punct("."), .id("New")]) { _, l, p in
    asset(Algorithms.hash(.sha512), [.digest], l, p, "sha512.New", Providers.goStandardLibrary)
  },
  rule([.id("sha512"), .punct("."), .id("Sum512")]) { _, l, p in
    asset(Algorithms.hash(.sha512), [.digest], l, p, "sha512.Sum512", Providers.goStandardLibrary)
  },
  rule([.id("sha512"), .punct("."), .id("Sum384")]) { _, l, p in
    asset(Algorithms.hash(.sha384), [.digest], l, p, "sha512.Sum384", Providers.goStandardLibrary)
  },
  // sha3
  rule([.id("sha3"), .punct("."), .id("New256")]) { _, l, p in
    asset(Algorithms.hash(.sha3_256), [.digest], l, p, "sha3.New256", Providers.goStandardLibrary)
  },
  rule([.id("sha3"), .punct("."), .id("New384")]) { _, l, p in
    asset(Algorithms.hash(.sha3_384), [.digest], l, p, "sha3.New384", Providers.goStandardLibrary)
  },
  rule([.id("sha3"), .punct("."), .id("New512")]) { _, l, p in
    asset(Algorithms.hash(.sha3_512), [.digest], l, p, "sha3.New512", Providers.goStandardLibrary)
  },

  // hmac.New(sha3.New256, key) — sha3 subpackage form; must be listed BEFORE the generic rule
  // so the more specific pattern wins at the same start position.
  rule([.id("hmac"), .punct("."), .id("New"), .punct("("), .id("sha3"), .punct("."), .captureId]) { caps, l, p in
    let hash: HashAlgorithm? = switch caps.first {
    case "New256": .sha3_256
    case "New384": .sha3_384
    case "New512": .sha3_512
    default: nil
    }
    return asset(Algorithms.hmac(hash), [.tag], l, p, "hmac.New(sha3.*)", Providers.goStandardLibrary)
  },
  // hmac.New(hashFn.FuncName, key) — capture both package and function name so that
  // sha512.New384 → HMAC-SHA384 (not HMAC-SHA512).
  rule([.id("hmac"), .punct("."), .id("New"), .punct("("), .captureId, .punct("."), .captureId]) { caps, l, p in
    let hash = goHashFromPkgAndFunc(caps.first, caps.last)
    return asset(Algorithms.hmac(hash), [.tag], l, p, "hmac.New", Providers.goStandardLibrary)
  },

  // RSA
  rule([.id("rsa"), .punct("."), .id("SignPKCS1v15")]) { _, l, p in
    asset(Algorithms.rsaSignature(pss: false), [.sign], l, p, "rsa.SignPKCS1v15", Providers.goStandardLibrary)
  },
  rule([.id("rsa"), .punct("."), .id("VerifyPKCS1v15")]) { _, l, p in
    asset(Algorithms.rsaSignature(pss: false), [.verify], l, p, "rsa.VerifyPKCS1v15", Providers.goStandardLibrary)
  },
  rule([.id("rsa"), .punct("."), .id("SignPSS")]) { _, l, p in
    asset(Algorithms.rsaSignature(pss: true), [.sign], l, p, "rsa.SignPSS", Providers.goStandardLibrary)
  },
  rule([.id("rsa"), .punct("."), .id("VerifyPSS")]) { _, l, p in
    asset(Algorithms.rsaSignature(pss: true), [.verify], l, p, "rsa.VerifyPSS", Providers.goStandardLibrary)
  },
  rule([.id("rsa"), .punct("."), .id("EncryptOAEP")]) { _, l, p in
    asset(Algorithms.rsaEncryption(padding: .oaep), [.encrypt], l, p, "rsa.EncryptOAEP", Providers.goStandardLibrary)
  },
  rule([.id("rsa"), .punct("."), .id("DecryptOAEP")]) { _, l, p in
    asset(Algorithms.rsaEncryption(padding: .oaep), [.decrypt], l, p, "rsa.DecryptOAEP", Providers.goStandardLibrary)
  },
  rule([.id("rsa"), .punct("."), .id("EncryptPKCS1v15")]) { _, l, p in
    asset(Algorithms.rsaEncryption(padding: .pkcs1v15), [.encrypt], l, p, "rsa.EncryptPKCS1v15", Providers.goStandardLibrary)
  },
  rule([.id("rsa"), .punct("."), .id("DecryptPKCS1v15")]) { _, l, p in
    asset(Algorithms.rsaEncryption(padding: .pkcs1v15), [.decrypt], l, p, "rsa.DecryptPKCS1v15", Providers.goStandardLibrary)
  },
  // rsa.GenerateKey(rand.Reader, 2048)
  rule([.id("rsa"), .punct("."), .id("GenerateKey"), .punct("("), .any, .punct("."), .any, .punct(","), .captureNumber]) { caps, l, p in
    let bits = caps.first.flatMap(Int.init)
    return asset(Algorithms.rsa(bits: bits), [.keygen], l, p, "rsa.GenerateKey", Providers.goStandardLibrary)
  },

  // ECDSA: ecdsa.GenerateKey(elliptic.P256(), rand)
  rule([.id("ecdsa"), .punct("."), .id("GenerateKey"), .punct("("), .id("elliptic"), .punct("."), .captureId]) { caps, l, p in
    let curve = goEllipticCurve(caps.first)
    return asset(Algorithms.ecdsa(curve: curve), [.keygen], l, p, "ecdsa.GenerateKey", Providers.goStandardLibrary)
  },
  rule([.id("ecdsa"), .punct("."), .id("Sign")]) { _, l, p in
    asset(Algorithms.ecdsa(), [.sign], l, p, "ecdsa.Sign", Providers.goStandardLibrary)
  },
  rule([.id("ecdsa"), .punct("."), .id("Verify")]) { _, l, p in
    asset(Algorithms.ecdsa(), [.verify], l, p, "ecdsa.Verify", Providers.goStandardLibrary)
  },

  // ECDH: ecdh.P256(), ecdh.P384(), ecdh.P521(), ecdh.X25519()
  rule([.id("ecdh"), .punct("."), .captureId]) { caps, l, p in
    let curve = goECDHCurve(caps.first)
    return asset(Algorithms.ecdh(curve: curve), [.generate], l, p, "ecdh.\(caps.first ?? "")", Providers.goStandardLibrary)
  },

  // Ed25519
  rule([.id("ed25519"), .punct("."), .id("GenerateKey")]) { _, l, p in
    asset(Algorithms.eddsa(curve: .ed25519), [.keygen], l, p, "ed25519.GenerateKey", Providers.goStandardLibrary)
  },
  rule([.id("ed25519"), .punct("."), .id("Sign")]) { _, l, p in
    asset(Algorithms.eddsa(curve: .ed25519), [.sign], l, p, "ed25519.Sign", Providers.goStandardLibrary)
  },
  rule([.id("ed25519"), .punct("."), .id("Verify")]) { _, l, p in
    asset(Algorithms.eddsa(curve: .ed25519), [.verify], l, p, "ed25519.Verify", Providers.goStandardLibrary)
  },

  // rand.Reader is only in crypto/rand (math/rand has no Reader field); always unambiguous
  rule([.id("rand"), .punct("."), .id("Reader")]) { _, l, p in
    asset(Algorithms.systemRandom, [.generate], l, p, "rand.Reader", Providers.goStandardLibrary)
  },

  // ML-KEM (Go 1.24+): the parameter set is in the function or type name
  rule([.id("mlkem"), .punct("."), .captureId]) { caps, l, p in
    guard let (set, functions) = goMLKEMIdentifiers[caps[0]] else { return CryptoDetection() }
    return asset(Algorithms.mlKEM(set), functions, l, p, "mlkem.\(caps[0])", Providers.goStandardLibrary)
  },

  // ML-DSA (Go 1.27), HPKE KEMs and TLS groups
  rule([.id("mldsa"), .punct("."), .captureId]) { caps, l, p in goPostQuantum("mldsa", caps[0], l, p) },
  rule([.id("hpke"), .punct("."), .captureId]) { caps, l, p in goPostQuantum("hpke", caps[0], l, p) },
  rule([.id("tls"), .punct("."), .captureId]) { caps, l, p in goPostQuantum("tls", caps[0], l, p) },

  // InsecureSkipVerify: true → warning diagnostic
  rule([.id("InsecureSkipVerify"), .punct(":"), .id("true")]) { _, l, p in
    CryptoDetection(diagnostics: [
      Diagnostic(severity: .warning, source: p, message: "InsecureSkipVerify: true disables TLS certificate verification")
    ])
  },
]

// MARK: - TLS protocol assets

private let goTLSRules: [TokenRule] = [
  rule([.id("tls"), .punct("."), .id("VersionTLS10")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.0")
    return proto(id, n, k, l, p, "tls.VersionTLS10")
  },
  rule([.id("tls"), .punct("."), .id("VersionTLS11")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.1")
    return proto(id, n, k, l, p, "tls.VersionTLS11")
  },
  rule([.id("tls"), .punct("."), .id("VersionTLS12")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.2")
    return proto(id, n, k, l, p, "tls.VersionTLS12")
  },
  rule([.id("tls"), .punct("."), .id("VersionTLS13")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.3")
    return proto(id, n, k, l, p, "tls.VersionTLS13")
  },
]

// MARK: - x/crypto

private let goXCryptoRules: [TokenRule] = [
  // chacha20poly1305 — lives in golang.org/x/crypto/chacha20poly1305
  rule([.id("chacha20poly1305"), .punct("."), .id("New")]) { _, l, p in
    asset(Algorithms.chaCha20Poly1305, [.encrypt, .decrypt], l, p, "chacha20poly1305.New", Providers.goXCrypto)
  },
  rule([.id("chacha20poly1305"), .punct("."), .id("NewX")]) { _, l, p in
    asset(Algorithms.xChaCha20Poly1305, [.encrypt, .decrypt], l, p, "chacha20poly1305.NewX", Providers.goXCrypto)
  },

  // hkdf.New(hash, secret, salt, info) — capture package and function (sha512.New384 → SHA-384)
  rule([.id("hkdf"), .punct("."), .id("New"), .punct("("), .captureId, .punct("."), .captureId]) { caps, l, p in
    let hash = goHashFromPkgAndFunc(caps.first, caps.last)
    return asset(Algorithms.hkdf(hash), [.keyderive], l, p, "hkdf.New", Providers.goXCrypto)
  },
  rule([.id("hkdf"), .punct("."), .id("New")]) { _, l, p in
    asset(Algorithms.hkdf(), [.keyderive], l, p, "hkdf.New", Providers.goXCrypto)
  },

  // scrypt.Key
  rule([.id("scrypt"), .punct("."), .id("Key")]) { _, l, p in
    asset(Algorithms.namedKDF("scrypt"), [.keyderive], l, p, "scrypt.Key", Providers.goXCrypto)
  },

  // argon2
  rule([.id("argon2"), .punct("."), .id("IDKey")]) { _, l, p in
    asset(Algorithms.namedKDF("Argon2id"), [.keyderive], l, p, "argon2.IDKey", Providers.goXCrypto)
  },
  rule([.id("argon2"), .punct("."), .id("Key")]) { _, l, p in
    asset(Algorithms.namedKDF("Argon2i"), [.keyderive], l, p, "argon2.Key", Providers.goXCrypto)
  },

  // curve25519 (x/crypto version)
  rule([.id("curve25519"), .punct("."), .id("X25519")]) { _, l, p in
    asset(Algorithms.ecdh(curve: .x25519), [.generate], l, p, "curve25519.X25519", Providers.goXCrypto)
  },
]

// MARK: - Helpers

private func rule(_ pattern: [PatternElement], build: @escaping @Sendable ([String], Int, RelativePath) -> CryptoDetection) -> TokenRule {
  TokenRule(pattern: pattern, build: build)
}

private func asset(_ spec: AlgorithmSpec, _ fns: Set<CryptoFunction>, _ line: Int, _ path: RelativePath, _ symbol: String, _ provider: CryptoProvider) -> CryptoDetection {
  CryptoDetection(assets: [spec.asset(fns, at: occ(path, line, symbol), provider: provider)])
}

private let goMLKEMIdentifiers: [String: (MLKEMParameterSet, Set<CryptoFunction>)] = [
  "GenerateKey768": (.k768, [.keygen, .encapsulate, .decapsulate]),
  "GenerateKey1024": (.k1024, [.keygen, .encapsulate, .decapsulate]),
  "NewDecapsulationKey768": (.k768, [.decapsulate]),
  "NewDecapsulationKey1024": (.k1024, [.decapsulate]),
  "NewEncapsulationKey768": (.k768, [.encapsulate]),
  "NewEncapsulationKey1024": (.k1024, [.encapsulate]),
  "DecapsulationKey768": (.k768, [.decapsulate]),
  "DecapsulationKey1024": (.k1024, [.decapsulate]),
  "EncapsulationKey768": (.k768, [.encapsulate]),
  "EncapsulationKey1024": (.k1024, [.encapsulate]),
]

private func goPostQuantum(_ pkg: String, _ name: String, _ line: Int, _ path: RelativePath) -> CryptoDetection {
  guard let spec = Algorithms.postQuantum(named: name) else { return CryptoDetection() }
  return asset(spec, [], line, path, "\(pkg).\(name)", Providers.goStandardLibrary)
}

private func proto(_ id: CryptoAssetID, _ name: String, _ kind: CryptoAssetKind, _ line: Int, _ path: RelativePath, _ symbol: String) -> CryptoDetection {
  CryptoDetection(assets: [
    CryptoAsset(id: id, name: name, kind: kind, occurrences: [occ(path, line, symbol)],
      providers: [Providers.goStandardLibrary])
  ])
}

private func goHashFromPkg(_ pkg: String?) -> HashAlgorithm? {
  switch pkg {
  case "sha256": return .sha256
  case "sha512": return .sha512
  case "sha1": return .sha1
  case "md5": return .md5
  case "sha3": return nil // subtype determined by function name separately
  default: return nil
  }
}

// Resolve the hash when both the package and the function name are visible.
// sha512.New384 → SHA-384 (not SHA-512); sha512.New512_256 → SHA-512/256.
private func goHashFromPkgAndFunc(_ pkg: String?, _ fn: String?) -> HashAlgorithm? {
  if pkg == "sha512" {
    switch fn {
    case "New384", "Sum384": return .sha384
    case "New512_256", "Sum512_256": return .sha512_256
    default: return .sha512
    }
  }
  if pkg == "sha256" {
    return fn == "New224" || fn == "Sum224" ? .sha224 : .sha256
  }
  return goHashFromPkg(pkg)
}

/// rand.Read is in both crypto/rand and (deprecated) math/rand.
/// Export this rule so TokenCryptoDetector.go can gate it on the crypto/rand import.
let goRandReadRule: TokenRule = rule(
  [.id("rand"), .punct("."), .id("Read")]) { _, l, p in
  asset(Algorithms.systemRandom, [.generate], l, p, "rand.Read", Providers.goStandardLibrary)
}

/// pbkdf2.Key exists in both golang.org/x/crypto/pbkdf2 and (Go 1.24+) crypto/pbkdf2.
/// Exported so TokenCryptoDetector.go can gate each on its import path and pick the provider.
let goXCryptoPBKDF2Rule: TokenRule = rule(
  [.id("pbkdf2"), .punct("."), .id("Key")]) { _, l, p in
  asset(Algorithms.pbkdf2(), [.keyderive], l, p, "pbkdf2.Key", Providers.goXCrypto)
}

let goStdlibPBKDF2Rule: TokenRule = rule(
  [.id("pbkdf2"), .punct("."), .id("Key")]) { _, l, p in
  asset(Algorithms.pbkdf2(), [.keyderive], l, p, "pbkdf2.Key", Providers.goStandardLibrary)
}

private func goEllipticCurve(_ name: String?) -> EllipticCurve? {
  switch name {
  case "P256": return .p256
  case "P384": return .p384
  case "P521": return .p521
  default: return nil
  }
}

private func goECDHCurve(_ name: String?) -> EllipticCurve? {
  switch name {
  case "P256": return .p256
  case "P384": return .p384
  case "P521": return .p521
  case "X25519": return .x25519
  default: return nil
  }
}
