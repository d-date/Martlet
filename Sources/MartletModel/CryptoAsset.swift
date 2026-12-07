import Foundation

// The cryptographic assets of a CycloneDX 1.6 CBOM, as Martlet models them. Raw values are the schema's
// enum spellings.

public enum CryptoPrimitive: String, Sendable, CaseIterable {
  case drbg, mac, signature, hash, pke, xof, kdf, kem, ae, combiner, other, unknown
  case blockCipher = "block-cipher"
  case streamCipher = "stream-cipher"
  case keyAgree = "key-agree"
}

public enum CryptoMode: String, Sendable, CaseIterable {
  case cbc, ecb, ccm, gcm, cfb, ofb, ctr, other, unknown
}

public enum CryptoPadding: String, Sendable, CaseIterable {
  case pkcs5, pkcs7, pkcs1v15, oaep, raw, other, unknown
}

public enum CryptoFunction: String, Sendable, CaseIterable, Comparable {
  case generate, keygen, encrypt, decrypt, digest, tag, keyderive, sign, verify, encapsulate, decapsulate, other,
    unknown

  public static func < (lhs: CryptoFunction, rhs: CryptoFunction) -> Bool { lhs.rawValue < rhs.rawValue }
}

public enum ExecutionEnvironment: String, Sendable, CaseIterable {
  case hardware, other, unknown
  case softwarePlainRAM = "software-plain-ram"
  case softwareEncryptedRAM = "software-encrypted-ram"
  case softwareTEE = "software-tee"
}

public struct AlgorithmProperties: Hashable, Sendable {
  public var primitive: CryptoPrimitive
  /// Key or digest size in bits as a string (`"256"`), or a named parameter set (`"ML-KEM-768"`).
  public var parameterSetIdentifier: String?
  /// A curve name as CycloneDX lists them, such as `secp256r1`, `x25519` or `brainpoolP256r1`.
  public var curve: String?
  public var mode: CryptoMode?
  public var padding: CryptoPadding?
  public var executionEnvironment: ExecutionEnvironment?
  public var classicalSecurityLevel: Int?
  /// 0 (broken by a quantum computer) to 6.
  public var nistQuantumSecurityLevel: Int?

  public init(
    primitive: CryptoPrimitive, parameterSetIdentifier: String? = nil, curve: String? = nil, mode: CryptoMode? = nil,
    padding: CryptoPadding? = nil, executionEnvironment: ExecutionEnvironment? = nil,
    classicalSecurityLevel: Int? = nil, nistQuantumSecurityLevel: Int? = nil
  ) {
    self.primitive = primitive
    self.parameterSetIdentifier = parameterSetIdentifier
    self.curve = curve
    self.mode = mode
    self.padding = padding
    self.executionEnvironment = executionEnvironment
    self.classicalSecurityLevel = classicalSecurityLevel
    self.nistQuantumSecurityLevel = nistQuantumSecurityLevel
  }
}

public struct CertificateProperties: Hashable, Sendable {
  public var subjectName: String?
  public var issuerName: String?
  public var notValidBefore: Date?
  public var notValidAfter: Date?
  public var signatureAlgorithm: CryptoAssetID?
  public var subjectPublicKey: CryptoAssetID?
  /// `X.509`.
  public var format: String
  /// The file extension it was found under, without the dot (`cer`, `pem`).
  public var fileExtension: String?

  public init(
    subjectName: String? = nil, issuerName: String? = nil, notValidBefore: Date? = nil, notValidAfter: Date? = nil,
    signatureAlgorithm: CryptoAssetID? = nil, subjectPublicKey: CryptoAssetID? = nil, format: String = "X.509",
    fileExtension: String? = nil
  ) {
    self.subjectName = subjectName
    self.issuerName = issuerName
    self.notValidBefore = notValidBefore
    self.notValidAfter = notValidAfter
    self.signatureAlgorithm = signatureAlgorithm
    self.subjectPublicKey = subjectPublicKey
    self.format = format
    self.fileExtension = fileExtension
  }
}

public enum RelatedMaterialType: String, Sendable, CaseIterable {
  case key, ciphertext, signature, digest, nonce, seed, salt, tag, password, credential, token, other, unknown
  case privateKey = "private-key"
  case publicKey = "public-key"
  case secretKey = "secret-key"
  case initializationVector = "initialization-vector"
  case sharedSecret = "shared-secret"
  case additionalData = "additional-data"
}

public struct RelatedMaterialProperties: Hashable, Sendable {
  public var type: RelatedMaterialType
  /// Key size in bits.
  public var size: Int?
  /// `PEM`, `DER`, `PKCS#8`, `PKCS#12`, `SPKI`.
  public var format: String?
  public var algorithm: CryptoAssetID?

  public init(type: RelatedMaterialType, size: Int? = nil, format: String? = nil, algorithm: CryptoAssetID? = nil) {
    self.type = type
    self.size = size
    self.format = format
    self.algorithm = algorithm
  }
}

public enum ProtocolType: String, Sendable, CaseIterable {
  case tls, ssh, ipsec, ike, sstp, wpa, other, unknown
}

public struct ProtocolProperties: Hashable, Sendable {
  public var type: ProtocolType
  public var version: String?

  public init(type: ProtocolType, version: String? = nil) {
    self.type = type
    self.version = version
  }
}

public enum CryptoAssetKind: Hashable, Sendable {
  case algorithm(AlgorithmProperties)
  case certificate(CertificateProperties)
  case relatedMaterial(RelatedMaterialProperties)
  case `protocol`(ProtocolProperties)

  /// The CycloneDX `assetType`.
  public var assetType: String {
    switch self {
    case .algorithm: "algorithm"
    case .certificate: "certificate"
    case .relatedMaterial: "related-crypto-material"
    case .protocol: "protocol"
    }
  }
}

/// A crypto asset's `bom-ref`: `crypto:<assetType>:<key>`. Two findings of one asset get the same ID, so
/// the key must be derived from everything that makes the asset what it is: an algorithm's canonical
/// name, a certificate's SHA-256 fingerprint, a key's algorithm and fingerprint.
public struct CryptoAssetID: Hashable, Comparable, Sendable {
  public let rawValue: String

  public init(rawValue: String) { self.rawValue = rawValue }

  public static func algorithm(_ name: String) -> CryptoAssetID { CryptoAssetID(rawValue: "crypto:algorithm:\(name)") }
  public static func certificate(sha256 hex: String) -> CryptoAssetID {
    CryptoAssetID(rawValue: "crypto:certificate:\(hex.lowercased())")
  }
  public static func relatedMaterial(_ key: String) -> CryptoAssetID {
    CryptoAssetID(rawValue: "crypto:related-crypto-material:\(key)")
  }
  public static func `protocol`(_ name: String) -> CryptoAssetID { CryptoAssetID(rawValue: "crypto:protocol:\(name)") }

  public static func < (lhs: CryptoAssetID, rhs: CryptoAssetID) -> Bool { lhs.rawValue < rhs.rawValue }
}

/// Where an asset was seen. `symbol` is the API or construct that matched, such as `AES.GCM.seal` or
/// `Cipher.getInstance("AES/GCM/NoPadding")`.
public struct CryptoOccurrence: Hashable, Comparable, Sendable {
  public let path: RelativePath
  /// 1-based; nil for a whole file such as a certificate.
  public let line: Int?
  public let symbol: String?

  public init(path: RelativePath, line: Int? = nil, symbol: String? = nil) {
    self.path = path
    self.line = line
    self.symbol = symbol
  }

  public static func < (lhs: CryptoOccurrence, rhs: CryptoOccurrence) -> Bool {
    (lhs.path.string, lhs.line ?? 0, lhs.symbol ?? "") < (rhs.path.string, rhs.line ?? 0, rhs.symbol ?? "")
  }
}

/// What implements an asset: a package that can appear in the SBOM, or a platform library.
public struct CryptoProvider: Hashable, Comparable, Sendable {
  /// The provider's `bom-ref` when it is not in the SBOM: its purl without a version for a package,
  /// `martlet:platform:<name>` for a platform library.
  public let id: String
  public let name: String
  /// For a package: its purl without version, qualifiers or subpath, matched against the SBOM's
  /// components. nil for a platform library.
  public let packageURL: String?

  public static func package(name: String, purl: String) -> CryptoProvider {
    CryptoProvider(id: purl, name: name, packageURL: purl)
  }

  public static func platform(_ name: String) -> CryptoProvider {
    CryptoProvider(id: "martlet:platform:\(name)", name: name, packageURL: nil)
  }

  public static func < (lhs: CryptoProvider, rhs: CryptoProvider) -> Bool { lhs.id < rhs.id }
}

public struct CryptoAsset: Sendable, Equatable {
  public let id: CryptoAssetID
  public var name: String
  public var kind: CryptoAssetKind
  public var oid: String?
  public var functions: Set<CryptoFunction>
  public var occurrences: Set<CryptoOccurrence>
  public var providers: Set<CryptoProvider>

  public init(
    id: CryptoAssetID, name: String, kind: CryptoAssetKind, oid: String? = nil, functions: Set<CryptoFunction> = [],
    occurrences: Set<CryptoOccurrence> = [], providers: Set<CryptoProvider> = []
  ) {
    self.id = id
    self.name = name
    self.kind = kind
    self.oid = oid
    self.functions = functions
    self.occurrences = occurrences
    self.providers = providers
  }
}

/// Every asset found in a scan, keyed by ID.
public struct CryptoInventory: Sendable, Equatable {
  public private(set) var assets: [CryptoAssetID: CryptoAsset] = [:]

  public init(_ assets: [CryptoAsset] = []) {
    for a in assets { insert(a) }
  }

  /// Folds `incoming` into an asset with the same ID. Evidence (functions, occurrences, providers) is
  /// unioned. The ID is derived from the asset's identity, so the rest should agree; when it does not,
  /// the smaller description wins, so the result does not depend on the order of insertion.
  public mutating func insert(_ incoming: CryptoAsset) {
    guard var existing = assets[incoming.id] else {
      assets[incoming.id] = incoming
      return
    }
    existing.functions.formUnion(incoming.functions)
    existing.occurrences.formUnion(incoming.occurrences)
    existing.providers.formUnion(incoming.providers)
    let mine = String(describing: (existing.name, existing.kind, existing.oid))
    let theirs = String(describing: (incoming.name, incoming.kind, incoming.oid))
    if theirs < mine {
      existing.name = incoming.name
      existing.kind = incoming.kind
      existing.oid = incoming.oid
    }
    assets[incoming.id] = existing
  }

  public mutating func formUnion(_ other: CryptoInventory) {
    for a in other.assets.values { insert(a) }
  }
}
