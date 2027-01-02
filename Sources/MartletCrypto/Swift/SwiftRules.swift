import MartletModel

// MARK: - Module groups (gates rule activation by import)

enum SwiftModules {
    static let cryptoKitOrCrypto: Set<String> = ["CryptoKit", "Crypto", "CryptoExtras"]
    static let extrasOnly: Set<String> = ["_CryptoExtras", "CryptoExtras"]
    static let all: Set<String> = cryptoKitOrCrypto.union(extrasOnly)
    static let security: Set<String> = ["Security"]
    static let commonCrypto: Set<String> = ["CommonCrypto"]
    // "Swift" is always implicitly imported; we seed it into imported-module sets at the start.
    static let stdlib: Set<String> = ["Swift"]
}

// MARK: - Provider from module

func swiftProvider(for module: String) -> CryptoProvider? {
    switch module {
    case "CryptoKit": return Providers.cryptoKit
    case "Crypto", "_CryptoExtras", "CryptoExtras": return Providers.swiftCrypto
    case "Security": return Providers.security
    case "CommonCrypto": return Providers.commonCrypto
    case "Swift": return Providers.swiftStandardLibrary
    default: return nil
    }
}

// MARK: - Hash name → HashAlgorithm

let hashNameToAlgorithm: [String: HashAlgorithm] = [
    "SHA256": .sha256, "SHA384": .sha384, "SHA512": .sha512,
    "SHA3_256": .sha3_256, "SHA3_384": .sha3_384, "SHA3_512": .sha3_512,
    "SHA1": .sha1, "MD5": .md5,
]

// MARK: - HPKE ciphersuite constant → AlgorithmSpec

// Keys are CryptoKit HPKE.Ciphersuite static member names (from CryptoKit.swiftinterface).
let hpkeCiphersuites: [String: AlgorithmSpec] = [
    "P256_SHA256_AES_GCM_256": Algorithms.hpke(suite: "P256-SHA256-AES-GCM-256"),
    "P384_SHA384_AES_GCM_256": Algorithms.hpke(suite: "P384-SHA384-AES-GCM-256"),
    "P521_SHA512_AES_GCM_256": Algorithms.hpke(suite: "P521-SHA512-AES-GCM-256"),
    "Curve25519_SHA256_ChachaPoly": Algorithms.hpke(suite: "Curve25519-SHA256-ChachaPoly"),
    "XWingMLKEM768X25519_SHA256_AES_GCM_256": Algorithms.xWing,
]

// MARK: - Security algorithm constant → (AlgorithmSpec, CryptoFunction)

struct SecAlgorithmInfo {
    let spec: AlgorithmSpec
    let function: CryptoFunction
}

// Both k-prefixed (ObjC-style) and camelCase (enum member) forms.
let secKeyAlgorithmConstants: [String: SecAlgorithmInfo] = {
    var d: [String: SecAlgorithmInfo] = [:]
    func add(_ name: String, _ spec: AlgorithmSpec, _ fn: CryptoFunction) {
        d[name] = SecAlgorithmInfo(spec: spec, function: fn)
    }
    // ECDSA — k-prefixed (SecKey.h) and Swift enum member forms
    for hash: (HashAlgorithm, String) in [(.sha1,"SHA1"),(.sha224,"SHA224"),(.sha256,"SHA256"),(.sha384,"SHA384"),(.sha512,"SHA512")] {
        add("kSecKeyAlgorithmECDSASignatureMessageX962\(hash.1)", Algorithms.ecdsa(hash: hash.0), .sign)
        add("kSecKeyAlgorithmECDSASignatureDigestX962\(hash.1)", Algorithms.ecdsa(hash: hash.0), .sign)
        add("kSecKeyAlgorithmECDSASignatureMessageRFC4754\(hash.1)", Algorithms.ecdsa(hash: hash.0), .sign)
        add("kSecKeyAlgorithmECDSASignatureDigestRFC4754\(hash.1)", Algorithms.ecdsa(hash: hash.0), .sign)
        add("ecdsaSignatureMessageX962\(hash.1)", Algorithms.ecdsa(hash: hash.0), .sign)
        add("ecdsaSignatureDigestX962\(hash.1)", Algorithms.ecdsa(hash: hash.0), .sign)
        add("ecdsaSignatureMessageRFC4754\(hash.1)", Algorithms.ecdsa(hash: hash.0), .sign)
        add("ecdsaSignatureDigestRFC4754\(hash.1)", Algorithms.ecdsa(hash: hash.0), .sign)
    }
    add("kSecKeyAlgorithmECDSASignatureDigestX962", Algorithms.ecdsa(), .sign)
    add("kSecKeyAlgorithmECDSASignatureDigestRFC4754", Algorithms.ecdsa(), .sign)
    add("kSecKeyAlgorithmECDSASignatureRFC4754", Algorithms.ecdsa(), .sign)
    // RSA PKCS1v15 signature — message and digest forms (SecKey.h)
    for hash: (HashAlgorithm, String) in [(.sha1,"SHA1"),(.sha224,"SHA224"),(.sha256,"SHA256"),(.sha384,"SHA384"),(.sha512,"SHA512")] {
        add("kSecKeyAlgorithmRSASignatureMessagePKCS1v15\(hash.1)", Algorithms.rsaSignature(pss: false, hash: hash.0), .sign)
        add("kSecKeyAlgorithmRSASignatureDigestPKCS1v15\(hash.1)", Algorithms.rsaSignature(pss: false, hash: hash.0), .sign)
        add("rsaSignatureMessagePKCS1v15\(hash.1)", Algorithms.rsaSignature(pss: false, hash: hash.0), .sign)
        add("rsaSignatureDigestPKCS1v15\(hash.1)", Algorithms.rsaSignature(pss: false, hash: hash.0), .sign)
    }
    add("kSecKeyAlgorithmRSASignatureDigestPKCS1v15Raw", Algorithms.rsaSignature(pss: false), .sign)
    add("kSecKeyAlgorithmRSASignatureRaw", Algorithms.rsaSignature(pss: false), .sign)
    add("rsaSignatureDigestPKCS1v15Raw", Algorithms.rsaSignature(pss: false), .sign)
    // RSA PSS signature — message and digest forms (SecKey.h)
    for hash: (HashAlgorithm, String) in [(.sha1,"SHA1"),(.sha224,"SHA224"),(.sha256,"SHA256"),(.sha384,"SHA384"),(.sha512,"SHA512")] {
        add("kSecKeyAlgorithmRSASignatureMessagePSS\(hash.1)", Algorithms.rsaSignature(pss: true, hash: hash.0), .sign)
        add("kSecKeyAlgorithmRSASignatureDigestPSS\(hash.1)", Algorithms.rsaSignature(pss: true, hash: hash.0), .sign)
        add("rsaSignatureMessagePSS\(hash.1)", Algorithms.rsaSignature(pss: true, hash: hash.0), .sign)
        add("rsaSignatureDigestPSS\(hash.1)", Algorithms.rsaSignature(pss: true, hash: hash.0), .sign)
    }
    // RSA OAEP encryption (SecKey.h)
    for hash: (HashAlgorithm, String) in [(.sha1,"SHA1"),(.sha224,"SHA224"),(.sha256,"SHA256"),(.sha384,"SHA384"),(.sha512,"SHA512")] {
        add("kSecKeyAlgorithmRSAEncryptionOAEP\(hash.1)", Algorithms.rsaEncryption(padding: .oaep, hash: hash.0), .encrypt)
        add("rsaEncryptionOAEP\(hash.1)", Algorithms.rsaEncryption(padding: .oaep, hash: hash.0), .encrypt)
    }
    // RSA PKCS1 encryption
    add("kSecKeyAlgorithmRSAEncryptionPKCS1", Algorithms.rsaEncryption(padding: .pkcs1v15), .encrypt)
    add("rsaEncryptionPKCS1", Algorithms.rsaEncryption(padding: .pkcs1v15), .encrypt)
    // RSA raw
    add("kSecKeyAlgorithmRSAEncryptionRaw", Algorithms.rsaEncryption(padding: .raw), .encrypt)
    add("rsaEncryptionRaw", Algorithms.rsaEncryption(padding: .raw), .encrypt)
    return d
}()

@Sendable private func secAttrECKey(_ bits: Int?) -> AlgorithmSpec {
    let curve: EllipticCurve? = switch bits { case 256: .p256; case 384: .p384; case 521: .p521; default: nil }
    return Algorithms.ecKey(curve: curve)
}

// kSecAttrKeyType value → (Int?) -> AlgorithmSpec
// EC key type constants map to ecKey (not ecdsa) because only the key type, not the operation, is visible.
let secAttrKeyTypeMap: [String: @Sendable (Int?) -> AlgorithmSpec] = [
    "kSecAttrKeyTypeRSA": { bits in Algorithms.rsa(bits: bits) },
    "kSecAttrKeyTypeECSECPrimeRandom": secAttrECKey,
    // The deprecated alias of kSecAttrKeyTypeECSECPrimeRandom.
    "kSecAttrKeyTypeEC": secAttrECKey,
]

// MARK: - CommonCrypto constants

// kCCAlgorithmAES128 == kCCAlgorithmAES (value 0); "128" is the block size, not the key size.
// CCCrypt's cipher, given the mode and padding its options set (nil when the options are not visible).
let ccCipherSpecs: [String: @Sendable (CryptoMode?, CryptoPadding?) -> AlgorithmSpec] = [
    "kCCAlgorithmAES": { Algorithms.aes(mode: $0, padding: $1) },
    "kCCAlgorithmAES128": { Algorithms.aes(mode: $0, padding: $1) },
    "kCCAlgorithmDES": { Algorithms.des(mode: $0, padding: $1) },
    "kCCAlgorithm3DES": { Algorithms.tripleDES(mode: $0, padding: $1) },
    "kCCAlgorithmRC4": { _, _ in Algorithms.rc4 },
]

let ccHashFunctionMap: [String: AlgorithmSpec] = [
    "CC_SHA1": Algorithms.hash(.sha1),
    "CC_SHA224": Algorithms.hash(.sha224),
    "CC_SHA256": Algorithms.hash(.sha256),
    "CC_SHA384": Algorithms.hash(.sha384),
    "CC_SHA512": Algorithms.hash(.sha512),
    "CC_MD5": Algorithms.hash(.md5),
]

let ccHmacAlgMap: [String: AlgorithmSpec] = [
    "kCCHmacAlgSHA1": Algorithms.hmac(.sha1),
    "kCCHmacAlgSHA224": Algorithms.hmac(.sha224),
    "kCCHmacAlgSHA256": Algorithms.hmac(.sha256),
    "kCCHmacAlgSHA384": Algorithms.hmac(.sha384),
    "kCCHmacAlgSHA512": Algorithms.hmac(.sha512),
    "kCCHmacAlgMD5": Algorithms.hmac(.md5),
]

let ccPbkdf2PrfMap: [String: HashAlgorithm] = [
    "kCCPRFHmacAlgSHA1": .sha1,
    "kCCPRFHmacAlgSHA224": .sha224,
    "kCCPRFHmacAlgSHA256": .sha256,
    "kCCPRFHmacAlgSHA384": .sha384,
    "kCCPRFHmacAlgSHA512": .sha512,
]

// MARK: - Rule

/// One entry in the rule registry.
struct SwiftRule: Sendable {
    /// Dotted path prefix to match, e.g. `["AES", "GCM"]`.
    let path: [String]
    /// At least one of these modules must be imported for the rule to fire.
    let modules: Set<String>
    /// Build the AlgorithmSpec; arg is the first generic parameter name, e.g. `"SHA256"`.
    let makeSpec: @Sendable (String?) -> AlgorithmSpec
    /// Terminal token (member after the prefix) → function set.
    let functions: [String: Set<CryptoFunction>]
    /// Used when the terminal is absent or not in `functions`.
    let defaultFunctions: Set<CryptoFunction>
}

extension SwiftRule {
    /// Convenience init for a fixed (non-generic) spec.
    init(
        _ path: [String], modules: Set<String>, spec: AlgorithmSpec,
        functions: [String: Set<CryptoFunction>] = [:],
        default defaultFunctions: Set<CryptoFunction> = []
    ) {
        self.path = path
        self.modules = modules
        self.makeSpec = { _ in spec }
        self.functions = functions
        self.defaultFunctions = defaultFunctions
    }

    /// Convenience init for a spec that depends on the generic argument.
    init(
        _ path: [String], modules: Set<String>,
        makeSpec: @Sendable @escaping (String?) -> AlgorithmSpec,
        functions: [String: Set<CryptoFunction>] = [:],
        default defaultFunctions: Set<CryptoFunction> = []
    ) {
        self.path = path
        self.modules = modules
        self.makeSpec = makeSpec
        self.functions = functions
        self.defaultFunctions = defaultFunctions
    }
}

// MARK: - Rule registry

// Rules are matched longest-prefix-first. When two rules share a path, the first wins.
// Longer paths must appear before shorter ones (e.g. ["AES","GCM"] before ["AES"]).
let swiftRules: [SwiftRule] = {
    // Shared function maps
    let sigFns: [String: Set<CryptoFunction>] = ["signature": [.sign], "isValidSignature": [.verify],
                                                  "PrivateKey": [.keygen], "PublicKey": [.keygen]]
    let kaFns: [String: Set<CryptoFunction>] = ["sharedSecretFromDHExchange": [.keyderive],
                                                 "PrivateKey": [.keygen], "PublicKey": [.keygen]]
    let kemFns: [String: Set<CryptoFunction>] = ["encapsulate": [.encapsulate], "decapsulate": [.decapsulate],
                                                  "PrivateKey": [.keygen], "PublicKey": [.keygen]]
    let hashFns: [String: Set<CryptoFunction>] = ["hash": [.digest], "init": [.digest], "update": [.digest]]
    let encDecFns: [String: Set<CryptoFunction>] = ["encrypt": [.encrypt], "decrypt": [.decrypt],
                                                     "PrivateKey": [.keygen], "PublicKey": [.keygen]]
    let all = SwiftModules.all
    let ck = SwiftModules.cryptoKitOrCrypto
    let ex = SwiftModules.extrasOnly

    return [
        // ── AES sub-namespaces (must precede a bare AES rule if one is added) ──────────
        .init(["AES", "GCM"], modules: ck,
              spec: Algorithms.aes(mode: .gcm),
              functions: ["seal": [.encrypt], "open": [.decrypt], "SealedBox": [.encrypt, .decrypt]],
              default: [.encrypt, .decrypt]),
        .init(["AES", "KeyWrap"], modules: ck,
              spec: Algorithms.aesKeyWrap(),
              functions: ["wrap": [.encrypt], "unwrap": [.decrypt]],
              default: [.encrypt, .decrypt]),
        .init(["AES", "_CBC"], modules: ex,
              spec: Algorithms.aes(mode: .cbc),
              functions: encDecFns, default: [.encrypt, .decrypt]),
        .init(["AES", "_CTR"], modules: ex,
              spec: Algorithms.aes(mode: .ctr),
              functions: ["encrypt": [.encrypt]], default: [.encrypt]),
        .init(["AES", "CMAC"], modules: ex,
              spec: Algorithms.cmac(),
              functions: ["authenticate": [.tag], "isValidAuthenticationCode": [.verify]],
              default: [.tag]),

        // ── ChaCha20-Poly1305 ─────────────────────────────────────────────────────────
        .init(["ChaChaPoly"], modules: ck,
              spec: Algorithms.chaCha20Poly1305,
              functions: ["seal": [.encrypt], "open": [.decrypt], "SealedBox": [.encrypt, .decrypt]],
              default: [.encrypt, .decrypt]),

        // ── Hashes ────────────────────────────────────────────────────────────────────
        .init(["Insecure", "SHA1"], modules: all, spec: Algorithms.hash(.sha1),
              functions: hashFns, default: [.digest]),
        .init(["Insecure", "MD5"], modules: all, spec: Algorithms.hash(.md5),
              functions: hashFns, default: [.digest]),

        .init(["SHA256"], modules: all, spec: Algorithms.hash(.sha256), functions: hashFns, default: [.digest]),
        .init(["SHA384"], modules: all, spec: Algorithms.hash(.sha384), functions: hashFns, default: [.digest]),
        .init(["SHA512"], modules: all, spec: Algorithms.hash(.sha512), functions: hashFns, default: [.digest]),
        // SHA3 available in CryptoKit (iOS 17+/macOS 14+) and swift-crypto/CryptoExtras
        .init(["SHA3_256"], modules: ck.union(ex),
              spec: Algorithms.hash(.sha3_256), functions: hashFns, default: [.digest]),
        .init(["SHA3_384"], modules: ck.union(ex),
              spec: Algorithms.hash(.sha3_384), functions: hashFns, default: [.digest]),
        .init(["SHA3_512"], modules: ck.union(ex),
              spec: Algorithms.hash(.sha3_512), functions: hashFns, default: [.digest]),

        // ── HMAC / HKDF (generic hash arg) ───────────────────────────────────────────
        .init(["HMAC"], modules: all,
              makeSpec: { arg in Algorithms.hmac(arg.flatMap { hashNameToAlgorithm[$0] }) },
              functions: ["authenticationCode": [.tag], "authenticate": [.tag],
                          "isValidAuthenticationCode": [.verify], "init": [.tag]],
              default: [.tag]),
        .init(["HKDF"], modules: all,
              makeSpec: { arg in Algorithms.hkdf(arg.flatMap { hashNameToAlgorithm[$0] }) },
              functions: ["deriveKey": [.keyderive], "init": [.keyderive]], default: [.keyderive]),

        // ── Elliptic-curve signing + key-agreement (longer prefixes first) ────────────
        .init(["SecureEnclave", "P256", "Signing"], modules: ["CryptoKit"],
              spec: Algorithms.ecdsa(curve: .p256).executing(in: .hardware),
              functions: sigFns, default: [.sign, .verify]),
        .init(["SecureEnclave", "P256", "KeyAgreement"], modules: ["CryptoKit"],
              spec: Algorithms.ecdh(curve: .p256).executing(in: .hardware),
              functions: kaFns, default: [.keyderive]),

        .init(["P256", "Signing"],    modules: all, spec: Algorithms.ecdsa(curve: .p256), functions: sigFns, default: [.sign, .verify]),
        .init(["P256", "KeyAgreement"], modules: all, spec: Algorithms.ecdh(curve: .p256), functions: kaFns, default: [.keyderive]),
        .init(["P384", "Signing"],    modules: all, spec: Algorithms.ecdsa(curve: .p384), functions: sigFns, default: [.sign, .verify]),
        .init(["P384", "KeyAgreement"], modules: all, spec: Algorithms.ecdh(curve: .p384), functions: kaFns, default: [.keyderive]),
        .init(["P521", "Signing"],    modules: all, spec: Algorithms.ecdsa(curve: .p521), functions: sigFns, default: [.sign, .verify]),
        .init(["P521", "KeyAgreement"], modules: all, spec: Algorithms.ecdh(curve: .p521), functions: kaFns, default: [.keyderive]),

        .init(["Curve25519", "Signing"],      modules: all, spec: Algorithms.eddsa(curve: .ed25519), functions: sigFns, default: [.sign, .verify]),
        .init(["Curve25519", "KeyAgreement"], modules: all, spec: Algorithms.ecdh(curve: .x25519), functions: kaFns, default: [.keyderive]),

        // ── Post-quantum ──────────────────────────────────────────────────────────────
        .init(["MLKEM768"],  modules: ck, spec: Algorithms.mlKEM(.k768),  functions: kemFns, default: [.encapsulate, .decapsulate]),
        .init(["MLKEM1024"], modules: ck, spec: Algorithms.mlKEM(.k1024), functions: kemFns, default: [.encapsulate, .decapsulate]),
        .init(["MLDSA65"],   modules: ck, spec: Algorithms.mlDSA(.d65),   functions: sigFns, default: [.sign, .verify]),
        .init(["MLDSA87"],   modules: ck, spec: Algorithms.mlDSA(.d87),   functions: sigFns, default: [.sign, .verify]),
        .init(["SecureEnclave", "MLKEM768"],  modules: ["CryptoKit"], spec: Algorithms.mlKEM(.k768).executing(in: .hardware),
              functions: kemFns, default: [.encapsulate, .decapsulate]),
        .init(["SecureEnclave", "MLKEM1024"], modules: ["CryptoKit"], spec: Algorithms.mlKEM(.k1024).executing(in: .hardware),
              functions: kemFns, default: [.encapsulate, .decapsulate]),
        .init(["SecureEnclave", "MLDSA65"],   modules: ["CryptoKit"], spec: Algorithms.mlDSA(.d65).executing(in: .hardware),
              functions: sigFns, default: [.sign, .verify]),
        .init(["SecureEnclave", "MLDSA87"],   modules: ["CryptoKit"], spec: Algorithms.mlDSA(.d87).executing(in: .hardware),
              functions: sigFns, default: [.sign, .verify]),
        .init(["XWingMLKEM768X25519"], modules: ck, spec: Algorithms.xWing, functions: kemFns, default: [.encapsulate, .decapsulate]),

        // ── HPKE ─────────────────────────────────────────────────────────────────────
        // Longer path wins: Ciphersuite constant resolved from terminal
        .init(["HPKE", "Ciphersuite"], modules: ck,
              makeSpec: { arg in hpkeCiphersuites[arg ?? ""] ?? Algorithms.hpke() },
              default: []),
        .init(["HPKE"], modules: ck,
              makeSpec: { arg in hpkeCiphersuites[arg ?? ""] ?? Algorithms.hpke() },
              functions: ["Sender": [.encrypt], "Recipient": [.decrypt]],
              default: []),

        // ── _CryptoExtras RSA / KDF ───────────────────────────────────────────────────
        // The padding scheme is an argument of the call that uses the key; see `rsaPaddings`.
        .init(["_RSA", "Signing"], modules: ex,
              spec: Algorithms.rsa(),
              functions: ["signature": [.sign], "isValidSignature": [.verify],
                          "PrivateKey": [.keygen], "PublicKey": [.keygen]],
              default: [.sign, .verify]),
        .init(["_RSA", "Encryption"], modules: ex,
              spec: Algorithms.rsa(),
              functions: encDecFns, default: [.encrypt, .decrypt]),
        .init(["KDF", "Insecure", "PBKDF2"], modules: ex,
              spec: Algorithms.pbkdf2(), functions: ["deriveKey": [.keyderive]], default: [.keyderive]),
        .init(["KDF", "Scrypt"], modules: ex,
              spec: Algorithms.namedKDF("scrypt"), functions: ["deriveKey": [.keyderive]], default: [.keyderive]),

        // ── SystemRandomNumberGenerator (always present, stdlib) ──────────────────────
        .init(["SystemRandomNumberGenerator"], modules: ["Swift"],
              spec: Algorithms.systemRandom,
              functions: ["next": [.generate]], default: [.generate]),
    ]
}()

// MARK: - Rule matching

/// Returns the best rule (longest prefix) for `parts`, or nil.
func matchRule(parts: [String], importedModules: Set<String>) -> (rule: SwiftRule, terminal: String?)? {
    var best: (rule: SwiftRule, terminal: String?)? = nil
    var bestLen = -1
    for rule in swiftRules {
        guard rule.modules.intersects(importedModules) else { continue }
        let n = rule.path.count
        guard n > bestLen, parts.count >= n, parts[..<n].elementsEqual(rule.path) else { continue }
        let terminal: String? = parts.count > n ? parts[n] : nil
        best = (rule, terminal)
        bestLen = n
    }
    return best
}

/// swift-crypto's RSA padding values, keyed by the method whose `padding:` argument they are, so a key
/// held in a variable still shows its scheme where it is used.
let rsaPaddings: [String: [String: AlgorithmSpec]] = [
    "signature": rsaSigningPaddings, "isValidSignature": rsaSigningPaddings,
    "encrypt": rsaEncryptionPaddings, "decrypt": rsaEncryptionPaddings,
]

private let rsaSigningPaddings: [String: AlgorithmSpec] = [
    "PSS": Algorithms.rsaSignature(pss: true),
    "insecurePKCS1v1_5": Algorithms.rsaSignature(pss: false),
]

private let rsaEncryptionPaddings: [String: AlgorithmSpec] = [
    "PKCS1_OAEP": Algorithms.rsaEncryption(padding: .oaep, hash: .sha1),
    "PKCS1_OAEP_SHA256": Algorithms.rsaEncryption(padding: .oaep, hash: .sha256),
    "insecurePKCS1v1_5": Algorithms.rsaEncryption(padding: .pkcs1v15),
]

let rsaPaddingFunctions: [String: CryptoFunction] = [
    "signature": .sign, "isValidSignature": .verify, "encrypt": .encrypt, "decrypt": .decrypt,
]
