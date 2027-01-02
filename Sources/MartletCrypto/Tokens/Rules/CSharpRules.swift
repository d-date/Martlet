import MartletCatalogers
import MartletModel

// Token rules for C# System.Security.Cryptography.

let csharpRules: [TokenRule] = csSymmetricRules + csHashRules + csMacRules + csRSARules
  + csECRules + csKDFRules + csRandomRules + csTLSRules + csPQCRules

private func cs(_ spec: AlgorithmSpec, _ fns: Set<CryptoFunction>, _ l: Int, _ p: RelativePath, _ sym: String) -> CryptoDetection {
  CryptoDetection(assets: [spec.asset(fns, at: occ(p, l, sym), provider: Providers.dotNet)])
}
private func rule(_ pattern: [PatternElement], _ build: @escaping @Sendable ([String], Int, RelativePath) -> CryptoDetection) -> TokenRule {
  TokenRule(pattern: pattern, build: build)
}

// MARK: - Post-quantum (.NET 10)

private let csPQCRules: [TokenRule] = ["MLKemAlgorithm", "MLDsaAlgorithm"].map { type in
  rule([.id(type), .punct("."), .captureId]) { caps, l, p in
    guard let spec = Algorithms.postQuantum(named: caps[0]) else { return CryptoDetection() }
    return cs(spec, [], l, p, "\(type).\(caps[0])")
  }
}

// MARK: - Symmetric ciphers

private let csSymmetricRules: [TokenRule] = [
  rule([.id("Aes"), .punct("."), .id("Create")]) { _, l, p in cs(Algorithms.aes(), [.encrypt, .decrypt], l, p, "Aes.Create()") },
  rule([.id("AesGcm"), .punct("(")]) { _, l, p in cs(Algorithms.aes(mode: .gcm), [.encrypt, .decrypt], l, p, "AesGcm(...)") },
  rule([.id("AesCcm"), .punct("(")]) { _, l, p in cs(Algorithms.aes(mode: .ccm), [.encrypt, .decrypt], l, p, "AesCcm(...)") },
  rule([.id("ChaCha20Poly1305"), .punct("(")]) { _, l, p in cs(Algorithms.chaCha20Poly1305, [.encrypt, .decrypt], l, p, "ChaCha20Poly1305(...)") },
  rule([.id("TripleDES"), .punct("."), .id("Create")]) { _, l, p in cs(Algorithms.tripleDES(), [.encrypt, .decrypt], l, p, "TripleDES.Create()") },
  rule([.id("DES"), .punct("."), .id("Create")]) { _, l, p in cs(Algorithms.des(), [.encrypt, .decrypt], l, p, "DES.Create()") },
  rule([.id("RC2"), .punct("."), .id("Create")]) { _, l, p in cs(Algorithms.otherCipher("RC2"), [.encrypt, .decrypt], l, p, "RC2.Create()") },
  // CipherMode.ECB — mode alone does not identify the cipher; record as unspecified block cipher
  rule([.id("CipherMode"), .punct("."), .id("ECB")]) { _, l, p in
    cs(Algorithms.unspecified(.blockCipher, mode: .ecb), [.encrypt, .decrypt], l, p, "CipherMode.ECB")
  },
]

// MARK: - Hashes

private let csHashNames: [(String, HashAlgorithm)] = [
  ("SHA1", .sha1), ("SHA256", .sha256), ("SHA384", .sha384), ("SHA512", .sha512),
  ("MD5", .md5), ("SHA3_256", .sha3_256), ("SHA3_384", .sha3_384), ("SHA3_512", .sha3_512),
]

private let csHashRules: [TokenRule] = csHashNames.flatMap { (name, h) -> [TokenRule] in [
  rule([.id(name), .punct("."), .id("Create")]) { _, l, p in cs(Algorithms.hash(h), [.digest], l, p, "\(name).Create()") },
  rule([.id(name), .punct("."), .id("HashData")]) { _, l, p in cs(Algorithms.hash(h), [.digest], l, p, "\(name).HashData(...)") },
  rule([.id(name), .punct("."), .id("TryHashData")]) { _, l, p in cs(Algorithms.hash(h), [.digest], l, p, "\(name).TryHashData(...)") },
]}

// MARK: - MAC

private let csMacNames: [(String, HashAlgorithm)] = [
  ("HMACSHA1", .sha1), ("HMACSHA256", .sha256), ("HMACSHA384", .sha384),
  ("HMACSHA512", .sha512), ("HMACMD5", .md5),
]

private let csMacRules: [TokenRule] = csMacNames.flatMap { name, h -> [TokenRule] in [
  rule([.id(name), .punct("(")]) { _, l, p in cs(Algorithms.hmac(h), [.tag], l, p, "\(name)(...)") },
  rule([.id(name), .punct("."), .id("HashData")]) { _, l, p in cs(Algorithms.hmac(h), [.tag], l, p, "\(name).HashData(...)") },
]}

// MARK: - RSA

private let csRSARules: [TokenRule] = [
  // RSA.Create(2048)
  rule([.id("RSA"), .punct("."), .id("Create"), .punct("("), .captureNumber]) { caps, l, p in
    let bits = caps.first.flatMap(Int.init)
    return cs(Algorithms.rsa(bits: bits), [.keygen], l, p, "RSA.Create(\(caps.first ?? ""))")
  },
  rule([.id("RSA"), .punct("."), .id("Create")]) { _, l, p in
    cs(Algorithms.rsa(), [.keygen], l, p, "RSA.Create()")
  },
  // RSASignaturePadding.Pkcs1 / .Pss
  rule([.id("RSASignaturePadding"), .punct("."), .id("Pkcs1")]) { _, l, p in
    cs(Algorithms.rsaSignature(pss: false), [.sign, .verify], l, p, "RSASignaturePadding.Pkcs1")
  },
  rule([.id("RSASignaturePadding"), .punct("."), .id("Pss")]) { _, l, p in
    cs(Algorithms.rsaSignature(pss: true), [.sign, .verify], l, p, "RSASignaturePadding.Pss")
  },
  // RSAEncryptionPadding.OaepSHA256 etc.
  rule([.id("RSAEncryptionPadding"), .punct("."), .id("OaepSHA256")]) { _, l, p in
    cs(Algorithms.rsaEncryption(padding: .oaep, hash: .sha256), [.encrypt, .decrypt], l, p, "RSAEncryptionPadding.OaepSHA256")
  },
  rule([.id("RSAEncryptionPadding"), .punct("."), .id("OaepSHA512")]) { _, l, p in
    cs(Algorithms.rsaEncryption(padding: .oaep, hash: .sha512), [.encrypt, .decrypt], l, p, "RSAEncryptionPadding.OaepSHA512")
  },
  rule([.id("RSAEncryptionPadding"), .punct("."), .id("Pkcs1")]) { _, l, p in
    cs(Algorithms.rsaEncryption(padding: .pkcs1v15), [.encrypt, .decrypt], l, p, "RSAEncryptionPadding.Pkcs1")
  },
]

// MARK: - Elliptic curves

private let csECRules: [TokenRule] = [
  // ECDsa.Create(ECCurve.NamedCurves.nistP256)
  rule([.id("ECDsa"), .punct("."), .id("Create"), .punct("("), .id("ECCurve"), .punct("."), .id("NamedCurves"), .punct("."), .captureId]) { caps, l, p in
    let curve = csCurve(caps.first)
    return cs(Algorithms.ecdsa(curve: curve), [.keygen], l, p, "ECDsa.Create(ECCurve.NamedCurves.\(caps.first ?? ""))")
  },
  rule([.id("ECDsa"), .punct("."), .id("Create")]) { _, l, p in
    cs(Algorithms.ecdsa(), [.keygen], l, p, "ECDsa.Create()")
  },
  rule([.id("ECDiffieHellman"), .punct("."), .id("Create")]) { _, l, p in
    cs(Algorithms.ecdh(), [.generate], l, p, "ECDiffieHellman.Create()")
  },
]

// MARK: - KDF

private let csKDFRules: [TokenRule] = [
  // new Rfc2898DeriveBytes(password, salt, iter, HashAlgorithmName.SHA256)
  // With explicit hash: (pass, salt, iter, HashAlgorithmName.SHA256)
  rule([.id("Rfc2898DeriveBytes"), .punct("("), .any, .punct(","), .any, .punct(","), .any, .punct(","), .id("HashAlgorithmName"), .punct("."), .captureId]) { caps, l, p in
    let hash = csHashAlgorithmName(caps.first)
    return cs(Algorithms.pbkdf2(hash), [.keyderive], l, p, "Rfc2898DeriveBytes(HashAlgorithmName.\(caps.first ?? ""))")
  },
  rule([.id("Rfc2898DeriveBytes"), .punct("(")]) { _, l, p in
    cs(Algorithms.pbkdf2(), [.keyderive], l, p, "Rfc2898DeriveBytes(...)")
  },
]

// MARK: - Random

private let csRandomRules: [TokenRule] = [
  rule([.id("RandomNumberGenerator"), .punct("."), .id("Fill")]) { _, l, p in
    cs(Algorithms.systemRandom, [.generate], l, p, "RandomNumberGenerator.Fill(...)")
  },
  rule([.id("RandomNumberGenerator"), .punct("."), .id("GetBytes")]) { _, l, p in
    cs(Algorithms.systemRandom, [.generate], l, p, "RandomNumberGenerator.GetBytes(...)")
  },
  rule([.id("RandomNumberGenerator"), .punct("."), .id("Create")]) { _, l, p in
    cs(Algorithms.systemRandom, [.generate], l, p, "RandomNumberGenerator.Create()")
  },
]

// MARK: - TLS

private let csTLSRules: [TokenRule] = [
  rule([.id("SslProtocols"), .punct("."), .id("Tls12")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.2")
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "SslProtocols.Tls12")], providers: [Providers.dotNet])])
  },
  rule([.id("SslProtocols"), .punct("."), .id("Tls13")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.3")
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "SslProtocols.Tls13")], providers: [Providers.dotNet])])
  },
  // SslProtocols.Tls is TLS 1.0 in .NET (not unversioned TLS)
  rule([.id("SslProtocols"), .punct("."), .id("Tls")]) { _, l, p in
    let (id, n, k) = Protocols.tls(version: "1.0")
    return CryptoDetection(assets: [CryptoAsset(id: id, name: n, kind: k, occurrences: [occ(p, l, "SslProtocols.Tls")], providers: [Providers.dotNet])])
  },
]

// MARK: - Helpers

private func csCurve(_ name: String?) -> EllipticCurve? {
  switch name {
  case "nistP256": return .p256
  case "nistP384": return .p384
  case "nistP521": return .p521
  case "brainpoolP256r1": return .brainpoolP256r1
  default: return nil
  }
}

private func csHashAlgorithmName(_ name: String?) -> HashAlgorithm? {
  switch name {
  case "SHA256": return .sha256
  case "SHA384": return .sha384
  case "SHA512": return .sha512
  case "SHA1": return .sha1
  case "MD5": return .md5
  default: return nil
  }
}
