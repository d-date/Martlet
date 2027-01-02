import MartletCatalogers
import MartletModel

// Token rules for Java and Kotlin using the Java Cryptography Architecture (JCA).
// Cipher.getInstance("AES/GCM/NoPadding"), MessageDigest.getInstance("SHA-256"), etc.

let javaRules: [TokenRule] = jcaInstanceRules + javaSecureRandomRules + javaECRules

// MARK: - JCA getInstance

// Covers all JCA factory classes that take a string algorithm name.
private let jcaFactories = [
  "Cipher", "MessageDigest", "Mac", "Signature",
  "KeyPairGenerator", "KeyGenerator", "KeyAgreement",
  "SecretKeyFactory", "SSLContext", "KEM",
]

private let jcaInstanceRules: [TokenRule] = jcaFactories.flatMap { factory -> [TokenRule] in
  [
    // Factory.getInstance("AES/GCM/NoPadding")
    TokenRule(
      pattern: [.id(factory), .punct("."), .id("getInstance"), .punct("("), .captureString, .punct(")")],
      build: { caps, l, p in
        guard let name = caps.first, let result = parseJCA(name, factory: factory) else {
          return CryptoDetection()
        }
        return jcaResult(result, l, p, "\(factory).getInstance(\"\(name)\")")
      }),
    // For Kotlin: Factory.getInstance("...") is the same syntax, plus also via companion object.
    // Also handle the two-arg form: getInstance("RSA", provider)
    TokenRule(
      pattern: [.id(factory), .punct("."), .id("getInstance"), .punct("("), .captureString, .punct(",")],
      build: { caps, l, p in
        guard let name = caps.first, let result = parseJCA(name, factory: factory) else {
          return CryptoDetection()
        }
        return jcaResult(result, l, p, "\(factory).getInstance(\"\(name)\")")
      }),
  ]
}

// MARK: - ECGenParameterSpec — provides curve information independently

private let javaECRules: [TokenRule] = [
  // new ECGenParameterSpec("secp256r1") — curve name
  TokenRule(
    pattern: [.id("ECGenParameterSpec"), .punct("("), .captureString, .punct(")")],
    build: { caps, l, p in
      guard let curveName = caps.first, let curve = ecCurveFromJCA(curveName) else {
        return CryptoDetection()
      }
      return CryptoDetection(assets: [
        // A parameter spec selects a curve only; it implies no operation (ECDSA, ECDH, ...).
        Algorithms.ecKey(curve: curve).asset([], at: occ(p, l, "ECGenParameterSpec(\"\(curveName)\")"),
          provider: Providers.javaCryptographyArchitecture)
      ])
    }),
]

// MARK: - SecureRandom

private let javaSecureRandomRules: [TokenRule] = [
  // new SecureRandom() or SecureRandom.getInstanceStrong(): the provider and the java.security settings
  // choose the generator, so the source does not say which one it is.
  TokenRule(
    pattern: [.id("SecureRandom"), .punct("(")],
    build: { _, l, p in
      CryptoDetection(assets: [
        Algorithms.unspecified(.drbg).asset([.generate], at: occ(p, l, "SecureRandom()"),
          provider: Providers.javaCryptographyArchitecture)
      ])
    }),
  TokenRule(
    pattern: [.id("SecureRandom"), .punct("."), .id("getInstanceStrong")],
    build: { _, l, p in
      CryptoDetection(assets: [
        Algorithms.unspecified(.drbg).asset([.generate], at: occ(p, l, "SecureRandom.getInstanceStrong()"),
          provider: Providers.javaCryptographyArchitecture)
      ])
    }),
]

// MARK: - Helpers

private func jcaResult(_ result: JCAResult, _ line: Int, _ path: RelativePath, _ symbol: String) -> CryptoDetection {
  switch result {
  case .algorithm(let spec, let fns):
    return CryptoDetection(assets: [
      spec.asset(fns, at: occ(path, line, symbol), provider: Providers.javaCryptographyArchitecture)
    ])
  case .proto(let id, let name, let kind):
    return CryptoDetection(assets: [
      CryptoAsset(id: id, name: name, kind: kind, occurrences: [occ(path, line, symbol)],
        providers: [Providers.javaCryptographyArchitecture])
    ])
  }
}

private func ecCurveFromJCA(_ name: String) -> EllipticCurve? {
  switch name.lowercased() {
  case "secp256r1", "prime256v1", "p-256", "p256": return .p256
  case "secp384r1", "p-384", "p384": return .p384
  case "secp521r1", "p-521", "p521": return .p521
  case "secp256k1": return .secp256k1
  case "x25519": return .x25519
  case "ed25519": return .ed25519
  default: return nil
  }
}
