import MartletModel

/// One algorithm as every detector names it. Detectors build assets from these so that, say, AES-GCM
/// seen in Swift and in Go becomes one asset with two occurrences.
public struct AlgorithmSpec: Hashable, Sendable {
  public let name: String
  public let properties: AlgorithmProperties
  public let oid: String?

  public init(name: String, properties: AlgorithmProperties, oid: String? = nil) {
    self.name = name
    self.properties = properties
    self.oid = oid
  }

  public var id: CryptoAssetID { .algorithm(name) }

  /// This algorithm seen once.
  public func asset(
    _ functions: Set<CryptoFunction> = [], at occurrence: CryptoOccurrence, provider: CryptoProvider? = nil
  ) -> CryptoAsset {
    CryptoAsset(
      id: id, name: name, kind: .algorithm(properties), oid: oid, functions: functions, occurrences: [occurrence],
      providers: provider.map { [$0] } ?? [])
  }

  /// The same algorithm run in another environment, such as a Secure Enclave key. The environment is
  /// part of the name, so the two stay separate assets.
  public func executing(in environment: ExecutionEnvironment) -> AlgorithmSpec {
    var p = properties
    p.executionEnvironment = environment
    return AlgorithmSpec(name: "\(name) (\(environment.rawValue))", properties: p, oid: oid)
  }
}

public enum HashAlgorithm: String, Sendable, CaseIterable {
  case md5 = "MD5", sha1 = "SHA-1", sha224 = "SHA-224", sha256 = "SHA-256", sha384 = "SHA-384", sha512 = "SHA-512"
  case sha512_256 = "SHA-512/256"
  case sha3_256 = "SHA3-256", sha3_384 = "SHA3-384", sha3_512 = "SHA3-512"
  case shake128 = "SHAKE128", shake256 = "SHAKE256"

  /// `SHA256` for use inside a compound name such as `HMAC-SHA256`.
  public var compact: String { rawValue.replacing("-", with: "") }

  var bits: Int? {
    switch self {
    case .md5: 128
    case .sha1: 160
    case .sha224: 224
    case .sha256, .sha512_256, .sha3_256: 256
    case .sha384, .sha3_384: 384
    case .sha512, .sha3_512: 512
    case .shake128, .shake256: nil
    }
  }

  /// Collision resistance against a quantum adversary, per NIST's categories.
  var quantumLevel: Int {
    switch self {
    case .md5, .sha1: 0
    case .sha224: 1
    case .sha256, .sha512_256, .sha3_256, .shake128: 2
    case .sha384, .sha3_384: 4
    case .sha512, .sha3_512, .shake256: 5
    }
  }

  var oid: String? {
    switch self {
    case .md5: "1.2.840.113549.2.5"
    case .sha1: "1.3.14.3.2.26"
    case .sha224: "2.16.840.1.101.3.4.2.4"
    case .sha256: "2.16.840.1.101.3.4.2.1"
    case .sha384: "2.16.840.1.101.3.4.2.2"
    case .sha512: "2.16.840.1.101.3.4.2.3"
    case .sha512_256: "2.16.840.1.101.3.4.2.6"
    case .sha3_256: "2.16.840.1.101.3.4.2.8"
    case .sha3_384: "2.16.840.1.101.3.4.2.9"
    case .sha3_512: "2.16.840.1.101.3.4.2.10"
    case .shake128: "2.16.840.1.101.3.4.2.11"
    case .shake256: "2.16.840.1.101.3.4.2.12"
    }
  }
}

public enum EllipticCurve: String, Sendable, CaseIterable {
  case p256 = "secp256r1", p384 = "secp384r1", p521 = "secp521r1", secp256k1
  case brainpoolP256r1, brainpoolP320r1, brainpoolP384r1, brainpoolP512r1
  case x25519, x448, ed25519, ed448

  /// The short form used in names: `P256`, `brainpoolP256r1`.
  public var shortName: String {
    switch self {
    case .p256: "P256"
    case .p384: "P384"
    case .p521: "P521"
    default: rawValue
    }
  }

  var classicalLevel: Int {
    switch self {
    case .p256, .secp256k1, .brainpoolP256r1, .x25519, .ed25519: 128
    case .brainpoolP320r1: 160
    case .p384, .brainpoolP384r1: 192
    case .x448, .ed448: 224
    case .p521, .brainpoolP512r1: 256
    }
  }
}

public enum MLKEMParameterSet: Int, Sendable, CaseIterable {
  case k512 = 512, k768 = 768, k1024 = 1024

  public var oid: String {
    switch self {
    case .k512: "2.16.840.1.101.3.4.4.1"
    case .k768: "2.16.840.1.101.3.4.4.2"
    case .k1024: "2.16.840.1.101.3.4.4.3"
    }
  }

  var quantumLevel: Int { self == .k512 ? 1 : self == .k768 ? 3 : 5 }

  init?(oid: String) {
    guard let set = Self.allCases.first(where: { $0.oid == oid }) else { return nil }
    self = set
  }
}

public enum MLDSAParameterSet: Int, Sendable, CaseIterable {
  case d44 = 44, d65 = 65, d87 = 87

  public var oid: String {
    switch self {
    case .d44: "2.16.840.1.101.3.4.3.17"
    case .d65: "2.16.840.1.101.3.4.3.18"
    case .d87: "2.16.840.1.101.3.4.3.19"
    }
  }

  var quantumLevel: Int { self == .d44 ? 2 : self == .d65 ? 3 : 5 }

  init?(oid: String) {
    guard let set = Self.allCases.first(where: { $0.oid == oid }) else { return nil }
    self = set
  }
}

/// A hybrid KEM, named as its spec names it.
public enum HybridKEM: String, Sendable, CaseIterable {
  case xWing = "X-Wing"
  case x25519MLKEM768 = "X25519MLKEM768"
  case secP256r1MLKEM768 = "SecP256r1MLKEM768"
  case secP384r1MLKEM1024 = "SecP384r1MLKEM1024"
  case mlkem768P256 = "MLKEM768-P256"
  case mlkem1024P384 = "MLKEM1024-P384"

  public var mlkem: MLKEMParameterSet {
    switch self {
    case .xWing, .x25519MLKEM768, .secP256r1MLKEM768, .mlkem768P256: .k768
    case .secP384r1MLKEM1024, .mlkem1024P384: .k1024
    }
  }

  var classicalGroup: String {
    switch self {
    case .xWing, .x25519MLKEM768: "X25519"
    case .secP256r1MLKEM768, .mlkem768P256: "P-256"
    case .secP384r1MLKEM1024, .mlkem1024P384: "P-384"
    }
  }
}

/// The canonical catalog. A name leaves out what the code does not show: AES whose key size is decided
/// elsewhere is `AES-GCM`, not a guessed `AES-256-GCM`.
public enum Algorithms {
  // MARK: Symmetric ciphers

  /// `AES-256-GCM`, `AES-GCM`, `AES-128`, `AES`.
  public static func aes(bits: Int? = nil, mode: CryptoMode? = nil, padding: CryptoPadding? = nil) -> AlgorithmSpec {
    let padding = blockPadding(padding, mode: mode)
    let name = (["AES", bits.map(String.init)] + modeAndPadding(mode, padding)).compactMap { $0 }
      .joined(separator: "-")
    let primitive: CryptoPrimitive = mode == .gcm || mode == .ccm ? .ae : .blockCipher
    let quantum = bits.map { $0 >= 256 ? 5 : $0 >= 192 ? 3 : 1 }
    return AlgorithmSpec(
      name: name,
      properties: AlgorithmProperties(
        primitive: primitive, parameterSetIdentifier: bits.map(String.init), mode: mode, padding: padding,
        classicalSecurityLevel: bits, nistQuantumSecurityLevel: quantum))
  }

  /// `3DES-CBC`, `3DES`. Two- and three-key variants share the name unless `keys` is known.
  public static func tripleDES(keys: Int? = nil, mode: CryptoMode? = nil, padding: CryptoPadding? = nil)
    -> AlgorithmSpec
  {
    let padding = blockPadding(padding, mode: mode)
    let name = (["3DES", keys.map { "\($0)KEY" }] + modeAndPadding(mode, padding)).compactMap { $0 }
      .joined(separator: "-")
    return AlgorithmSpec(
      name: name,
      properties: AlgorithmProperties(
        primitive: .blockCipher, parameterSetIdentifier: keys.map { String($0 * 56) }, mode: mode, padding: padding,
        classicalSecurityLevel: keys == 3 ? 112 : keys == 2 ? 80 : nil, nistQuantumSecurityLevel: 0))
  }

  public static func des(mode: CryptoMode? = nil, padding: CryptoPadding? = nil) -> AlgorithmSpec {
    let padding = blockPadding(padding, mode: mode)
    return AlgorithmSpec(
      name: (["DES"] + modeAndPadding(mode, padding)).compactMap { $0 }.joined(separator: "-"),
      properties: AlgorithmProperties(
        primitive: .blockCipher, parameterSetIdentifier: "56", mode: mode, padding: padding,
        classicalSecurityLevel: 56, nistQuantumSecurityLevel: 0))
  }

  public static let chaCha20Poly1305 = AlgorithmSpec(
    name: "ChaCha20-Poly1305",
    properties: AlgorithmProperties(
      primitive: .ae, parameterSetIdentifier: "256", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5),
    oid: "1.2.840.113549.1.9.16.3.18")

  /// XChaCha20-Poly1305 (24-byte nonce); distinct from `chaCha20Poly1305`.
  public static let xChaCha20Poly1305 = AlgorithmSpec(
    name: "XChaCha20-Poly1305",
    properties: AlgorithmProperties(
      primitive: .ae, parameterSetIdentifier: "256", classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5))

  public static let chaCha20 = AlgorithmSpec(
    name: "ChaCha20",
    properties: AlgorithmProperties(
      primitive: .streamCipher, parameterSetIdentifier: "256", classicalSecurityLevel: 256,
      nistQuantumSecurityLevel: 5))

  public static let rc4 = AlgorithmSpec(
    name: "RC4", properties: AlgorithmProperties(primitive: .streamCipher, nistQuantumSecurityLevel: 0))

  /// AES Key Wrap (RFC 3394): `AES-KW`, `AES-128-KW`. Distinct from AES-GCM or AES-CBC.
  public static func aesKeyWrap(bits: Int? = nil) -> AlgorithmSpec {
    let name = ["AES", bits.map(String.init), "KW"].compactMap { $0 }.joined(separator: "-")
    let quantum = bits.map { $0 >= 256 ? 5 : $0 >= 192 ? 3 : 1 }
    return AlgorithmSpec(
      name: name,
      properties: AlgorithmProperties(
        primitive: .other, parameterSetIdentifier: bits.map(String.init),
        classicalSecurityLevel: bits, nistQuantumSecurityLevel: quantum))
  }

  /// Any other named cipher (`Blowfish`, `Camellia`, `SM4`), with what is known of it.
  public static func otherCipher(
    _ name: String, bits: Int? = nil, mode: CryptoMode? = nil, primitive: CryptoPrimitive = .blockCipher
  ) -> AlgorithmSpec {
    AlgorithmSpec(
      name: [name, bits.map(String.init), mode.map { $0.rawValue.uppercased() }].compactMap { $0 }
        .joined(separator: "-"),
      properties: AlgorithmProperties(primitive: primitive, parameterSetIdentifier: bits.map(String.init), mode: mode))
  }

  // MARK: Hashes, MACs, KDFs

  public static func hash(_ h: HashAlgorithm) -> AlgorithmSpec {
    AlgorithmSpec(
      name: h.rawValue,
      properties: AlgorithmProperties(
        primitive: h == .shake128 || h == .shake256 ? .xof : .hash, parameterSetIdentifier: h.bits.map(String.init),
        nistQuantumSecurityLevel: h.quantumLevel),
      oid: h.oid)
  }

  /// `HMAC-SHA256`, or `HMAC` when the hash is not visible.
  public static func hmac(_ h: HashAlgorithm? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: ["HMAC", h?.compact].compactMap { $0 }.joined(separator: "-"),
      properties: AlgorithmProperties(primitive: .mac, parameterSetIdentifier: h?.bits.map(String.init)))
  }

  /// `AES-CMAC`, `AES-128-CMAC`.
  public static func cmac(aesBits: Int? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: ["AES", aesBits.map(String.init), "CMAC"].compactMap { $0 }.joined(separator: "-"),
      properties: AlgorithmProperties(primitive: .mac, parameterSetIdentifier: aesBits.map(String.init)))
  }

  public static let poly1305 = AlgorithmSpec(name: "Poly1305", properties: AlgorithmProperties(primitive: .mac))

  public static func hkdf(_ h: HashAlgorithm? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: ["HKDF", h?.compact].compactMap { $0 }.joined(separator: "-"),
      properties: AlgorithmProperties(primitive: .kdf))
  }

  /// `PBKDF2-HMAC-SHA256`, `PBKDF2`.
  public static func pbkdf2(_ h: HashAlgorithm? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: ["PBKDF2", h.map { "HMAC-\($0.compact)" }].compactMap { $0 }.joined(separator: "-"),
      properties: AlgorithmProperties(primitive: .kdf), oid: "1.2.840.113549.1.5.12")
  }

  /// A password hash or KDF known by name only: `scrypt`, `bcrypt`, `Argon2id`.
  public static func namedKDF(_ name: String) -> AlgorithmSpec {
    AlgorithmSpec(name: name, properties: AlgorithmProperties(primitive: .kdf))
  }

  // MARK: Public-key algorithms

  /// An RSA key whose use is not visible: `RSA-2048`, `RSA`.
  public static func rsa(bits: Int? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: ["RSA", bits.map(String.init)].compactMap { $0 }.joined(separator: "-"),
      properties: AlgorithmProperties(
        primitive: .pke, parameterSetIdentifier: bits.map(String.init), classicalSecurityLevel: bits.map(rsaLevel),
        nistQuantumSecurityLevel: 0),
      oid: "1.2.840.113549.1.1.1")
  }

  /// `RSASSA-PKCS1-v1_5-SHA256`, `RSASSA-PSS-SHA256`, `RSASSA-PKCS1-v1_5`. `padding` is `.pkcs1v15` or
  /// `.other` for PSS (CycloneDX has no PSS padding value).
  public static func rsaSignature(pss: Bool, hash: HashAlgorithm? = nil, bits: Int? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: [pss ? "RSASSA-PSS" : "RSASSA-PKCS1-v1_5", hash?.compact, bits.map(String.init)].compactMap { $0 }
        .joined(separator: "-"),
      properties: AlgorithmProperties(
        primitive: .signature, parameterSetIdentifier: bits.map(String.init), padding: pss ? .other : .pkcs1v15,
        classicalSecurityLevel: bits.map(rsaLevel), nistQuantumSecurityLevel: 0),
      oid: pss ? "1.2.840.113549.1.1.10" : rsaPKCS1SignatureOID(hash))
  }

  /// `RSAES-OAEP-SHA256`, `RSAES-PKCS1-v1_5`, `RSA-RAW`.
  public static func rsaEncryption(padding: CryptoPadding, hash: HashAlgorithm? = nil, bits: Int? = nil)
    -> AlgorithmSpec
  {
    let scheme =
      switch padding {
      case .oaep: "RSAES-OAEP"
      case .pkcs1v15: "RSAES-PKCS1-v1_5"
      case .raw: "RSA-RAW"
      default: "RSAES"
      }
    return AlgorithmSpec(
      name: [scheme, padding == .oaep ? hash?.compact : nil, bits.map(String.init)].compactMap { $0 }
        .joined(separator: "-"),
      properties: AlgorithmProperties(
        primitive: .pke, parameterSetIdentifier: bits.map(String.init), padding: padding,
        classicalSecurityLevel: bits.map(rsaLevel), nistQuantumSecurityLevel: 0),
      oid: padding == .oaep ? "1.2.840.113549.1.1.7" : "1.2.840.113549.1.1.1")
  }

  /// `ECDSA-P256-SHA256`, `ECDSA-P256`, `ECDSA`.
  public static func ecdsa(curve: EllipticCurve? = nil, hash: HashAlgorithm? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: ["ECDSA", curve?.shortName, hash?.compact].compactMap { $0 }.joined(separator: "-"),
      properties: AlgorithmProperties(
        primitive: .signature, curve: curve?.rawValue, classicalSecurityLevel: curve?.classicalLevel,
        nistQuantumSecurityLevel: 0),
      oid: ecdsaOID(hash))
  }

  /// `ECDH-P256`, `X25519`, `X448`, `ECDH`.
  public static func ecdh(curve: EllipticCurve? = nil) -> AlgorithmSpec {
    let name =
      switch curve {
      case .x25519: "X25519"
      case .x448: "X448"
      case let c?: "ECDH-\(c.shortName)"
      case nil: "ECDH"
      }
    return AlgorithmSpec(
      name: name,
      properties: AlgorithmProperties(
        primitive: .keyAgree, curve: curve?.rawValue, classicalSecurityLevel: curve?.classicalLevel,
        nistQuantumSecurityLevel: 0),
      oid: curve == .x25519 ? "1.3.101.110" : curve == .x448 ? "1.3.101.111" : nil)
  }

  /// `Ed25519` or `Ed448`; `EdDSA` when the curve is not visible.
  public static func eddsa(curve: EllipticCurve? = nil) -> AlgorithmSpec {
    let name = curve == .ed448 ? "Ed448" : curve == .ed25519 ? "Ed25519" : "EdDSA"
    return AlgorithmSpec(
      name: name,
      properties: AlgorithmProperties(
        primitive: .signature, curve: curve?.rawValue, classicalSecurityLevel: curve?.classicalLevel,
        nistQuantumSecurityLevel: 0),
      oid: curve == .ed448 ? "1.3.101.113" : curve == .ed25519 ? "1.3.101.112" : nil)
  }

  /// FIPS 203: `ML-KEM-768`; `ML-KEM` when the source does not show the parameter set.
  public static func mlKEM(_ set: MLKEMParameterSet?) -> AlgorithmSpec {
    let name = set.map { "ML-KEM-\($0.rawValue)" } ?? "ML-KEM"
    return AlgorithmSpec(
      name: name,
      properties: AlgorithmProperties(
        primitive: .kem, parameterSetIdentifier: set.map { _ in name },
        nistQuantumSecurityLevel: set?.quantumLevel),
      oid: set?.oid)
  }

  /// FIPS 204: `ML-DSA-65`; `ML-DSA` when the source does not show the parameter set.
  public static func mlDSA(_ set: MLDSAParameterSet?) -> AlgorithmSpec {
    let name = set.map { "ML-DSA-\($0.rawValue)" } ?? "ML-DSA"
    return AlgorithmSpec(
      name: name,
      properties: AlgorithmProperties(
        primitive: .signature, parameterSetIdentifier: set.map { _ in name },
        nistQuantumSecurityLevel: set?.quantumLevel),
      oid: set?.oid)
  }

  public static func hybridKEM(_ kem: HybridKEM) -> AlgorithmSpec {
    AlgorithmSpec(
      name: kem.rawValue,
      properties: AlgorithmProperties(
        primitive: .combiner, parameterSetIdentifier: "ML-KEM-\(kem.mlkem.rawValue)+\(kem.classicalGroup)",
        nistQuantumSecurityLevel: kem.mlkem.quantumLevel))
  }

  /// Any PQC algorithm by the name a source writes it (`ML-KEM-768`, `MLKem768`, `X25519MLKEM768`), or
  /// nil. `X25519MLKEM768` (TLS) and `MLKEM768X25519` (X-Wing) are different algorithms.
  public static func postQuantum(named name: String) -> AlgorithmSpec? {
    pqcByName[name.uppercased().filter { $0 != "-" && $0 != "_" }]
  }

  private static let pqcByName: [String: AlgorithmSpec] = {
    var table: [String: AlgorithmSpec] = [
      "MLKEM": mlKEM(nil), "MLDSA": mlDSA(nil),
      "MLKEM768X25519": hybridKEM(.xWing), "XWINGMLKEM768X25519": hybridKEM(.xWing),
    ]
    for set in MLKEMParameterSet.allCases { table["MLKEM\(set.rawValue)"] = mlKEM(set) }
    for set in MLDSAParameterSet.allCases { table["MLDSA\(set.rawValue)"] = mlDSA(set) }
    for kem in HybridKEM.allCases {
      table[kem.rawValue.uppercased().filter { $0 != "-" }] = hybridKEM(kem)
    }
    return table
  }()

  /// An EC key whose use (signing, key-agreement) is not visible at the site: `EC-P256`, `EC`.
  /// Distinct from `ecdsa` and `ecdh`; use those when the operation is known.
  public static func ecKey(curve: EllipticCurve? = nil) -> AlgorithmSpec {
    let name = curve.map { "EC-\($0.shortName)" } ?? "EC"
    return AlgorithmSpec(
      name: name,
      properties: AlgorithmProperties(
        primitive: .other, curve: curve?.rawValue, classicalSecurityLevel: curve?.classicalLevel,
        nistQuantumSecurityLevel: 0))
  }

  /// The X-Wing hybrid KEM (ML-KEM-768 + X25519).
  public static let xWing = hybridKEM(.xWing)

  /// RFC 9180 HPKE with its ciphersuite as written, such as `P256-SHA256-AES-GCM-256`; nil when not
  /// visible.
  public static func hpke(suite: String? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: ["HPKE", suite].compactMap { $0 }.joined(separator: "-"),
      properties: AlgorithmProperties(primitive: .pke, parameterSetIdentifier: suite))
  }

  /// An operation whose algorithm the code does not show, such as `SecKeyCreateSignature` with the
  /// algorithm in a variable: `unspecified-signature`. It records that the operation happens without
  /// guessing what it is.
  /// A mode seen without its cipher, such as Go's `cipher.NewGCM(block)`, keeps the mode:
  /// `unspecified-block-cipher-ECB`, so that ECB stays visible.
  public static func unspecified(_ primitive: CryptoPrimitive, mode: CryptoMode? = nil) -> AlgorithmSpec {
    AlgorithmSpec(
      name: ["unspecified-\(primitive.rawValue)", mode.map { $0.rawValue.uppercased() }].compactMap { $0 }
        .joined(separator: "-"),
      properties: AlgorithmProperties(primitive: primitive, mode: mode))
  }

  // MARK: Randomness

  /// The operating system's CSPRNG, however it is reached (`SecRandomCopyBytes`, `crypto/rand`,
  /// `SecureRandom`, `secrets`).
  public static let systemRandom = AlgorithmSpec(
    name: "OS-CSPRNG", properties: AlgorithmProperties(primitive: .drbg))

  // MARK: Helpers

  /// CTR, GCM and CCM turn a block cipher into a stream, so they take no padding; any given is dropped
  /// so that `AES/GCM/NoPadding` and `AES.GCM` are one asset.
  static func blockPadding(_ padding: CryptoPadding?, mode: CryptoMode?) -> CryptoPadding? {
    mode == .ctr || mode == .gcm || mode == .ccm ? nil : padding
  }

  /// A block cipher's padding is part of what it is, so it is part of the name: `CBC-PKCS5`,
  /// `CBC-NoPadding`.
  static func modeAndPadding(_ mode: CryptoMode?, _ padding: CryptoPadding?) -> [String?] {
    let paddingName: String? =
      switch padding {
      case nil: nil
      case .raw: "NoPadding"
      case let p?: p.rawValue.uppercased()
      }
    return [mode.map { $0.rawValue.uppercased() }, paddingName]
  }

  static func rsaLevel(_ bits: Int) -> Int {
    switch bits {
    case ..<1024: 0
    case ..<2048: 80
    case ..<3072: 112
    case ..<7680: 128
    case ..<15360: 192
    default: 256
    }
  }

  static func rsaPKCS1SignatureOID(_ h: HashAlgorithm?) -> String? {
    switch h {
    case .md5: "1.2.840.113549.1.1.4"
    case .sha1: "1.2.840.113549.1.1.5"
    case .sha224: "1.2.840.113549.1.1.14"
    case .sha256: "1.2.840.113549.1.1.11"
    case .sha384: "1.2.840.113549.1.1.12"
    case .sha512: "1.2.840.113549.1.1.13"
    default: nil
    }
  }

  static func ecdsaOID(_ h: HashAlgorithm?) -> String? {
    switch h {
    case .sha1: "1.2.840.10045.4.1"
    case .sha224: "1.2.840.10045.4.3.1"
    case .sha256: "1.2.840.10045.4.3.2"
    case .sha384: "1.2.840.10045.4.3.3"
    case .sha512: "1.2.840.10045.4.3.4"
    default: nil
    }
  }
}

public enum Protocols {
  /// `TLS`, `TLSv1.2`, `TLSv1.3`.
  public static func tls(version: String? = nil) -> (id: CryptoAssetID, name: String, kind: CryptoAssetKind) {
    let name = ["TLS", version.map { "v\($0)" }].compactMap { $0 }.joined()
    return (.protocol(name), name, .protocol(ProtocolProperties(type: .tls, version: version)))
  }

  /// `SSLv3` — named SSLv3 (not TLS) to avoid ambiguity; CycloneDX type is `tls` (closest valid value).
  public static func ssl(version: String? = nil) -> (id: CryptoAssetID, name: String, kind: CryptoAssetKind) {
    let name = ["SSL", version.map { "v\($0)" }].compactMap { $0 }.joined()
    return (.protocol(name), name, .protocol(ProtocolProperties(type: .tls, version: version)))
  }
}
