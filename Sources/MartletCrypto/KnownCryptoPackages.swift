import MartletModel

/// Crypto libraries whose presence in an SBOM is itself a finding. Maps the purl without version
/// (the form `PackageURL.description` produces when `version` is nil) to a display name, for every
/// SwiftPM and npm package Martlet's catalogers can find.
public enum KnownCryptoPackages {
  public static let all: [String: String] = {
    var t: [String: String] = [:]
    // Swift
    t["pkg:swift/github.com/apple/swift-crypto"] = "swift-crypto"
    t["pkg:swift/github.com/apple/swift-certificates"] = "swift-certificates"
    t["pkg:swift/github.com/krzyzanowskim/OpenSSL-Package"] = "OpenSSL-Package"
    t["pkg:swift/github.com/apple/swift-nio-ssl"] = "swift-nio-ssl"
    t["pkg:swift/github.com/krzyzanowskim/CryptoSwift"] = "CryptoSwift"
    t["pkg:swift/github.com/airsidemobile/JOSESwift"] = "JOSESwift"
    t["pkg:swift/github.com/vapor/jwt-kit"] = "jwt-kit"
    t["pkg:swift/github.com/swift-server/swift-jwt"] = "swift-jwt"
    t["pkg:swift/github.com/Kitura/Swift-JWT"] = "Swift-JWT"
    t["pkg:swift/github.com/jedisct1/swift-sodium"] = "swift-sodium"
    t["pkg:swift/github.com/google/tink-swift"] = "tink-swift"
    // npm
    t["pkg:npm/crypto-js"] = "crypto-js"
    t["pkg:npm/node-forge"] = "node-forge"
    t["pkg:npm/jose"] = "jose"
    t["pkg:npm/jsonwebtoken"] = "jsonwebtoken"
    t["pkg:npm/bcrypt"] = "bcrypt"
    t["pkg:npm/bcryptjs"] = "bcryptjs"
    t["pkg:npm/argon2"] = "argon2"
    t["pkg:npm/tweetnacl"] = "tweetnacl"
    t["pkg:npm/libsodium-wrappers"] = "libsodium-wrappers"
    t["pkg:npm/%40noble/hashes"] = "@noble/hashes"
    t["pkg:npm/%40noble/curves"] = "@noble/curves"
    t["pkg:npm/elliptic"] = "elliptic"
    t["pkg:npm/sjcl"] = "sjcl"
    t["pkg:npm/openpgp"] = "openpgp"
    return t
  }()
}
