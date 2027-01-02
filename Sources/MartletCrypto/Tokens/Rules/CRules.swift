import MartletCatalogers
import MartletModel

// Token rules for C, C++, Objective-C using OpenSSL EVP_*, CommonCrypto, and Security framework.

let cRules: [TokenRule] = opensslRules + opensslPQCRules + commonCryptoRules + securityRules

private func cr(_ spec: AlgorithmSpec, _ fns: Set<CryptoFunction>, _ l: Int, _ p: RelativePath, _ sym: String, _ prov: CryptoProvider) -> CryptoDetection {
  CryptoDetection(assets: [spec.asset(fns, at: occ(p, l, sym), provider: prov)])
}
private func rule(_ pattern: [PatternElement], _ build: @escaping @Sendable ([String], Int, RelativePath) -> CryptoDetection) -> TokenRule {
  TokenRule(pattern: pattern, build: build)
}

// MARK: - OpenSSL 3.5 post-quantum, named by string

private func opensslPQC(_ names: [String], _ fns: Set<CryptoFunction>, _ symbol: String, _ l: Int, _ p: RelativePath) -> CryptoDetection {
  CryptoDetection(assets: names.compactMap { name in
    Algorithms.postQuantum(named: name).map { $0.asset(fns, at: occ(p, l, "\(symbol)(\"\(name)\")"), provider: Providers.openSSL) }
  })
}

private let opensslPQCRules: [TokenRule] = [
  rule([.id("EVP_PKEY_Q_keygen"), .punct("("), .skipArg, .punct(","), .skipArg, .punct(","), .captureString]) { caps, l, p in
    opensslPQC([caps[0]], [.keygen], "EVP_PKEY_Q_keygen", l, p)
  },
] + ["EVP_PKEY_CTX_new_from_name", "EVP_SIGNATURE_fetch", "EVP_KEM_fetch", "EVP_KEYMGMT_fetch"].map { fn in
  rule([.id(fn), .punct("("), .skipArg, .punct(","), .captureString]) { caps, l, p in
    opensslPQC([caps[0]], [], fn, l, p)
  }
} + ["SSL_CTX_set1_groups_list", "SSL_set1_groups_list"].map { fn in
  rule([.id(fn), .punct("("), .skipArg, .punct(","), .captureString]) { caps, l, p in
    opensslPQC(opensslGroups(caps[0]), [], fn, l, p)
  }
}

/// The groups an OpenSSL group list ends up with: `:` and `/` separate groups, `*` and `?` prefixes are
/// dropped, a repeated group is ignored, and a `-` prefix removes the group listed so far.
private func opensslGroups(_ list: String) -> [String] {
  var groups: [String] = []
  for element in list.split(whereSeparator: { $0 == ":" || $0 == "/" }) {
    let name = element.drop { "*?-".contains($0) }
    let listed = groups.firstIndex { $0.uppercased() == name.uppercased() }
    if element[..<name.startIndex].contains("-") {
      if let listed { groups.remove(at: listed) }
    } else if listed == nil {
      groups.append(String(name))
    }
  }
  return groups
}

// MARK: - OpenSSL EVP_*

private let opensslRules: [TokenRule] = [
  // EVP cipher functions
  rule([.id("EVP_aes_128_gcm")]) { _, l, p in cr(Algorithms.aes(bits: 128, mode: .gcm), [.encrypt, .decrypt], l, p, "EVP_aes_128_gcm()", Providers.openSSL) },
  rule([.id("EVP_aes_256_gcm")]) { _, l, p in cr(Algorithms.aes(bits: 256, mode: .gcm), [.encrypt, .decrypt], l, p, "EVP_aes_256_gcm()", Providers.openSSL) },
  rule([.id("EVP_aes_128_cbc")]) { _, l, p in cr(Algorithms.aes(bits: 128, mode: .cbc), [.encrypt, .decrypt], l, p, "EVP_aes_128_cbc()", Providers.openSSL) },
  rule([.id("EVP_aes_256_cbc")]) { _, l, p in cr(Algorithms.aes(bits: 256, mode: .cbc), [.encrypt, .decrypt], l, p, "EVP_aes_256_cbc()", Providers.openSSL) },
  rule([.id("EVP_aes_128_ecb")]) { _, l, p in cr(Algorithms.aes(bits: 128, mode: .ecb), [.encrypt, .decrypt], l, p, "EVP_aes_128_ecb()", Providers.openSSL) },
  rule([.id("EVP_aes_256_ecb")]) { _, l, p in cr(Algorithms.aes(bits: 256, mode: .ecb), [.encrypt, .decrypt], l, p, "EVP_aes_256_ecb()", Providers.openSSL) },
  rule([.id("EVP_aes_128_ctr")]) { _, l, p in cr(Algorithms.aes(bits: 128, mode: .ctr), [.encrypt, .decrypt], l, p, "EVP_aes_128_ctr()", Providers.openSSL) },
  rule([.id("EVP_aes_256_ctr")]) { _, l, p in cr(Algorithms.aes(bits: 256, mode: .ctr), [.encrypt, .decrypt], l, p, "EVP_aes_256_ctr()", Providers.openSSL) },
  rule([.id("EVP_des_ede3_cbc")]) { _, l, p in cr(Algorithms.tripleDES(mode: .cbc), [.encrypt, .decrypt], l, p, "EVP_des_ede3_cbc()", Providers.openSSL) },
  rule([.id("EVP_des_cbc")]) { _, l, p in cr(Algorithms.des(mode: .cbc), [.encrypt, .decrypt], l, p, "EVP_des_cbc()", Providers.openSSL) },
  rule([.id("EVP_rc4")]) { _, l, p in cr(Algorithms.rc4, [.encrypt, .decrypt], l, p, "EVP_rc4()", Providers.openSSL) },
  rule([.id("EVP_chacha20_poly1305")]) { _, l, p in cr(Algorithms.chaCha20Poly1305, [.encrypt, .decrypt], l, p, "EVP_chacha20_poly1305()", Providers.openSSL) },
  rule([.id("EVP_chacha20")]) { _, l, p in cr(Algorithms.chaCha20, [.encrypt, .decrypt], l, p, "EVP_chacha20()", Providers.openSSL) },

  // EVP digest functions
  rule([.id("EVP_sha1")]) { _, l, p in cr(Algorithms.hash(.sha1), [.digest], l, p, "EVP_sha1()", Providers.openSSL) },
  rule([.id("EVP_sha224")]) { _, l, p in cr(Algorithms.hash(.sha224), [.digest], l, p, "EVP_sha224()", Providers.openSSL) },
  rule([.id("EVP_sha256")]) { _, l, p in cr(Algorithms.hash(.sha256), [.digest], l, p, "EVP_sha256()", Providers.openSSL) },
  rule([.id("EVP_sha384")]) { _, l, p in cr(Algorithms.hash(.sha384), [.digest], l, p, "EVP_sha384()", Providers.openSSL) },
  rule([.id("EVP_sha512")]) { _, l, p in cr(Algorithms.hash(.sha512), [.digest], l, p, "EVP_sha512()", Providers.openSSL) },
  rule([.id("EVP_sha3_256")]) { _, l, p in cr(Algorithms.hash(.sha3_256), [.digest], l, p, "EVP_sha3_256()", Providers.openSSL) },
  rule([.id("EVP_sha3_512")]) { _, l, p in cr(Algorithms.hash(.sha3_512), [.digest], l, p, "EVP_sha3_512()", Providers.openSSL) },
  rule([.id("EVP_md5")]) { _, l, p in cr(Algorithms.hash(.md5), [.digest], l, p, "EVP_md5()", Providers.openSSL) },

  // HMAC(EVP_sha256(), ...) — the first arg is the digest
  rule([.id("HMAC"), .punct("("), .id("EVP_sha256")]) { _, l, p in cr(Algorithms.hmac(.sha256), [.tag], l, p, "HMAC(EVP_sha256(),...)", Providers.openSSL) },
  rule([.id("HMAC"), .punct("("), .id("EVP_sha512")]) { _, l, p in cr(Algorithms.hmac(.sha512), [.tag], l, p, "HMAC(EVP_sha512(),...)", Providers.openSSL) },
  rule([.id("HMAC"), .punct("("), .id("EVP_sha384")]) { _, l, p in cr(Algorithms.hmac(.sha384), [.tag], l, p, "HMAC(EVP_sha384(),...)", Providers.openSSL) },
  rule([.id("HMAC"), .punct("("), .id("EVP_sha1")]) { _, l, p in cr(Algorithms.hmac(.sha1), [.tag], l, p, "HMAC(EVP_sha1(),...)", Providers.openSSL) },
  rule([.id("HMAC"), .punct("("), .id("EVP_md5")]) { _, l, p in cr(Algorithms.hmac(.md5), [.tag], l, p, "HMAC(EVP_md5(),...)", Providers.openSSL) },

  // EVP_PKEY_RSA, EVP_PKEY_EC
  rule([.id("EVP_PKEY_RSA")]) { _, l, p in cr(Algorithms.rsa(), [.keygen], l, p, "EVP_PKEY_RSA", Providers.openSSL) },
  rule([.id("EVP_PKEY_EC")]) { _, l, p in cr(Algorithms.ecKey(), [.keygen], l, p, "EVP_PKEY_EC", Providers.openSSL) },
  rule([.id("EVP_PKEY_ED25519")]) { _, l, p in cr(Algorithms.eddsa(curve: .ed25519), [.keygen], l, p, "EVP_PKEY_ED25519", Providers.openSSL) },
  rule([.id("EVP_PKEY_X25519")]) { _, l, p in cr(Algorithms.ecdh(curve: .x25519), [.keygen], l, p, "EVP_PKEY_X25519", Providers.openSSL) },

  // RSA padding constants: PKCS1/none pad both signing and encryption, so only OAEP implies a use.
  rule([.id("RSA_PKCS1_OAEP_PADDING")]) { _, l, p in cr(Algorithms.rsaEncryption(padding: .oaep), [.encrypt, .decrypt], l, p, "RSA_PKCS1_OAEP_PADDING", Providers.openSSL) },
  rule([.id("RSA_PKCS1_PADDING")]) { _, l, p in cr(Algorithms.rsa(), [], l, p, "RSA_PKCS1_PADDING", Providers.openSSL) },
  rule([.id("RSA_NO_PADDING")]) { _, l, p in cr(Algorithms.rsa(), [], l, p, "RSA_NO_PADDING", Providers.openSSL) },

  // EC curve NID
  rule([.id("NID_X9_62_prime256v1")]) { _, l, p in cr(Algorithms.ecKey(curve: .p256), [.keygen], l, p, "NID_X9_62_prime256v1", Providers.openSSL) },
  rule([.id("NID_secp384r1")]) { _, l, p in cr(Algorithms.ecKey(curve: .p384), [.keygen], l, p, "NID_secp384r1", Providers.openSSL) },
  rule([.id("NID_secp521r1")]) { _, l, p in cr(Algorithms.ecKey(curve: .p521), [.keygen], l, p, "NID_secp521r1", Providers.openSSL) },
  rule([.id("NID_X25519")]) { _, l, p in cr(Algorithms.ecdh(curve: .x25519), [.keygen], l, p, "NID_X25519", Providers.openSSL) },
  rule([.id("NID_ED25519")]) { _, l, p in cr(Algorithms.eddsa(curve: .ed25519), [.keygen], l, p, "NID_ED25519", Providers.openSSL) },

  // PKCS5_PBKDF2_HMAC(pass, plen, salt, slen, iter, md, keylen, out)
  rule([.id("PKCS5_PBKDF2_HMAC"), .punct("(")]) { _, l, p in cr(Algorithms.pbkdf2(), [.keyderive], l, p, "PKCS5_PBKDF2_HMAC(...)", Providers.openSSL) },

  // RAND_bytes(buf, num)
  rule([.id("RAND_bytes")]) { _, l, p in cr(Algorithms.systemRandom, [.generate], l, p, "RAND_bytes(...)", Providers.openSSL) },
  rule([.id("RAND_priv_bytes")]) { _, l, p in cr(Algorithms.systemRandom, [.generate], l, p, "RAND_priv_bytes(...)", Providers.openSSL) },

  // TLS version constants
  rule([.id("TLS1_2_VERSION")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.2")
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "TLS1_2_VERSION")], providers: [Providers.openSSL])])
  },
  rule([.id("TLS1_3_VERSION")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.3")
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "TLS1_3_VERSION")], providers: [Providers.openSSL])])
  },
  rule([.id("SSL_CTX_set_min_proto_version")]) { _, l, p in
    let (id, n, k) = Protocols.tls()
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "SSL_CTX_set_min_proto_version()")], providers: [Providers.openSSL])])
  },
]

// MARK: - CommonCrypto

private let commonCryptoRules: [TokenRule] = [
  // CCCrypt(op, kCCAlgorithmAES, options, key, ...)
  rule([.id("CCCrypt"), .punct("("), .captureAny, .punct(","), .captureId]) { caps, l, p in
    guard caps.count == 2, let spec = ccAlgorithmConst(caps[1]) else { return CryptoDetection() }
    let algConst = caps[1]
    // Only a literal kCCEncrypt/kCCDecrypt shows the direction; a variable op leaves it unknown.
    let fns: Set<CryptoFunction> = caps[0] == "kCCEncrypt" ? [.encrypt] : caps[0] == "kCCDecrypt" ? [.decrypt] : []
    return cr(spec, fns, l, p, "CCCrypt(..., \(algConst), ...)", Providers.commonCrypto)
  },
  // Also match the kCCAlgorithm* constants standalone
  rule([.id("kCCAlgorithmAES")]) { _, l, p in cr(Algorithms.aes(), [], l, p, "kCCAlgorithmAES", Providers.commonCrypto) },
  rule([.id("kCCAlgorithmAES128")]) { _, l, p in cr(Algorithms.aes(), [], l, p, "kCCAlgorithmAES128", Providers.commonCrypto) },
  rule([.id("kCCAlgorithm3DES")]) { _, l, p in cr(Algorithms.tripleDES(), [], l, p, "kCCAlgorithm3DES", Providers.commonCrypto) },
  rule([.id("kCCAlgorithmDES")]) { _, l, p in cr(Algorithms.des(), [], l, p, "kCCAlgorithmDES", Providers.commonCrypto) },
  rule([.id("kCCAlgorithmRC4")]) { _, l, p in cr(Algorithms.rc4, [], l, p, "kCCAlgorithmRC4", Providers.commonCrypto) },
  // kCCOptionECBMode — mode alone does not identify the cipher (could be AES, 3DES, etc.)
  rule([.id("kCCOptionECBMode")]) { _, l, p in cr(Algorithms.unspecified(.blockCipher, mode: .ecb), [], l, p, "kCCOptionECBMode", Providers.commonCrypto) },

  // CC_SHA256(data, len, digest) etc.
  rule([.id("CC_SHA1")]) { _, l, p in cr(Algorithms.hash(.sha1), [.digest], l, p, "CC_SHA1(...)", Providers.commonCrypto) },
  rule([.id("CC_SHA224")]) { _, l, p in cr(Algorithms.hash(.sha224), [.digest], l, p, "CC_SHA224(...)", Providers.commonCrypto) },
  rule([.id("CC_SHA256")]) { _, l, p in cr(Algorithms.hash(.sha256), [.digest], l, p, "CC_SHA256(...)", Providers.commonCrypto) },
  rule([.id("CC_SHA384")]) { _, l, p in cr(Algorithms.hash(.sha384), [.digest], l, p, "CC_SHA384(...)", Providers.commonCrypto) },
  rule([.id("CC_SHA512")]) { _, l, p in cr(Algorithms.hash(.sha512), [.digest], l, p, "CC_SHA512(...)", Providers.commonCrypto) },
  rule([.id("CC_MD5")]) { _, l, p in cr(Algorithms.hash(.md5), [.digest], l, p, "CC_MD5(...)", Providers.commonCrypto) },

  // CCHmac(kCCHmacAlgSHA256, key, klen, data, dlen, macOut)
  rule([.id("CCHmac"), .punct("("), .captureId]) { caps, l, p in
    let hash = ccHmacAlg(caps.first)
    return cr(Algorithms.hmac(hash), [.tag], l, p, "CCHmac(\(caps.first ?? ""), ...)", Providers.commonCrypto)
  },

  // CCKeyDerivationPBKDF / CCCalibratePBKDF
  rule([.id("CCKeyDerivationPBKDF")]) { _, l, p in cr(Algorithms.pbkdf2(), [.keyderive], l, p, "CCKeyDerivationPBKDF(...)", Providers.commonCrypto) },
]

// MARK: - Security framework (Objective-C / C)

private let securityRules: [TokenRule] = [
  // SecKeyCreateSignature(key, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256, ...)
  rule([.id("SecKeyCreateSignature"), .punct("("), .any, .punct(","), .captureId]) { caps, l, p in
    guard let alg = caps.first, let spec = secKeyAlgorithm(alg) else { return CryptoDetection() }
    return CryptoDetection(assets: [spec.asset([.sign], at: occ(p, l, "SecKeyCreateSignature(..., \(alg))"), provider: Providers.security)])
  },
  rule([.id("SecKeyVerifySignature"), .punct("("), .any, .punct(","), .captureId]) { caps, l, p in
    guard let alg = caps.first, let spec = secKeyAlgorithm(alg) else { return CryptoDetection() }
    return CryptoDetection(assets: [spec.asset([.verify], at: occ(p, l, "SecKeyVerifySignature(..., \(alg))"), provider: Providers.security)])
  },
  rule([.id("SecKeyCreateEncryptedData"), .punct("("), .any, .punct(","), .captureId]) { caps, l, p in
    guard let alg = caps.first, let spec = secKeyAlgorithm(alg) else { return CryptoDetection() }
    return CryptoDetection(assets: [spec.asset([.encrypt], at: occ(p, l, "SecKeyCreateEncryptedData(..., \(alg))"), provider: Providers.security)])
  },
  rule([.id("SecKeyCreateDecryptedData"), .punct("("), .any, .punct(","), .captureId]) { caps, l, p in
    guard let alg = caps.first, let spec = secKeyAlgorithm(alg) else { return CryptoDetection() }
    return CryptoDetection(assets: [spec.asset([.decrypt], at: occ(p, l, "SecKeyCreateDecryptedData(..., \(alg))"), provider: Providers.security)])
  },
  // SecRandomCopyBytes(kSecRandomDefault, count, bytes)
  rule([.id("SecRandomCopyBytes")]) { _, l, p in
    cr(Algorithms.systemRandom, [.generate], l, p, "SecRandomCopyBytes(...)", Providers.security)
  },
  // kSecKeyAlgorithm* standalone: identifies the algorithm only; the operation rules above supply functions.
  rule([.id("kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256")]) { _, l, p in cr(Algorithms.rsaSignature(pss: false, hash: .sha256), [], l, p, "kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256", Providers.security) },
  rule([.id("kSecKeyAlgorithmRSASignatureMessagePSSSHA256")]) { _, l, p in cr(Algorithms.rsaSignature(pss: true, hash: .sha256), [], l, p, "kSecKeyAlgorithmRSASignatureMessagePSSSHA256", Providers.security) },
  rule([.id("kSecKeyAlgorithmECDSASignatureMessageX962SHA256")]) { _, l, p in cr(Algorithms.ecdsa(hash: .sha256), [], l, p, "kSecKeyAlgorithmECDSASignatureMessageX962SHA256", Providers.security) },
  rule([.id("kSecKeyAlgorithmRSAEncryptionOAEPSHA256")]) { _, l, p in cr(Algorithms.rsaEncryption(padding: .oaep, hash: .sha256), [], l, p, "kSecKeyAlgorithmRSAEncryptionOAEPSHA256", Providers.security) },
  rule([.id("kSecKeyAlgorithmRSAEncryptionPKCS1")]) { _, l, p in cr(Algorithms.rsaEncryption(padding: .pkcs1v15), [], l, p, "kSecKeyAlgorithmRSAEncryptionPKCS1", Providers.security) },
]

// MARK: - Helpers

private func ccAlgorithmConst(_ name: String) -> AlgorithmSpec? {
  switch name {
  case "kCCAlgorithmAES", "kCCAlgorithmAES128": return Algorithms.aes()
  case "kCCAlgorithm3DES": return Algorithms.tripleDES()
  case "kCCAlgorithmDES": return Algorithms.des()
  case "kCCAlgorithmRC4": return Algorithms.rc4
  case "kCCAlgorithmRC2": return Algorithms.otherCipher("RC2")
  default: return nil
  }
}

private func ccHmacAlg(_ name: String?) -> HashAlgorithm? {
  switch name {
  case "kCCHmacAlgSHA256": return .sha256
  case "kCCHmacAlgSHA512": return .sha512
  case "kCCHmacAlgSHA384": return .sha384
  case "kCCHmacAlgSHA1": return .sha1
  case "kCCHmacAlgMD5": return .md5
  default: return nil
  }
}

private func secKeyAlgorithm(_ name: String) -> AlgorithmSpec? {
  let n = name
  if n.contains("PKCS1v15") || n.contains("PKCS1V15") {
    if n.contains("SHA256") { return Algorithms.rsaSignature(pss: false, hash: .sha256) }
    if n.contains("SHA512") { return Algorithms.rsaSignature(pss: false, hash: .sha512) }
    if n.contains("SHA384") { return Algorithms.rsaSignature(pss: false, hash: .sha384) }
    if n.contains("SHA1") { return Algorithms.rsaSignature(pss: false, hash: .sha1) }
    if n.contains("Encryption") { return Algorithms.rsaEncryption(padding: .pkcs1v15) }
    return Algorithms.rsaSignature(pss: false)
  }
  if n.contains("PSS") {
    if n.contains("SHA256") { return Algorithms.rsaSignature(pss: true, hash: .sha256) }
    return Algorithms.rsaSignature(pss: true)
  }
  if n.contains("ECDSA") || n.contains("X962") {
    if n.contains("SHA256") { return Algorithms.ecdsa(hash: .sha256) }
    if n.contains("SHA512") { return Algorithms.ecdsa(hash: .sha512) }
    return Algorithms.ecdsa()
  }
  if n.contains("OAEP") {
    if n.contains("SHA256") { return Algorithms.rsaEncryption(padding: .oaep, hash: .sha256) }
    return Algorithms.rsaEncryption(padding: .oaep)
  }
  if n.contains("RSAEncryptionRaw") { return Algorithms.rsaEncryption(padding: .raw) }
  if n.contains("RSAEncryption") { return Algorithms.rsaEncryption(padding: .pkcs1v15) }
  return nil
}
