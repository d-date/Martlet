import MartletModel

/// Providers that detectors attribute assets to. A package provider is matched to the SBOM by purl.
public enum Providers {
  // Apple
  public static let cryptoKit = CryptoProvider.platform("CryptoKit")
  public static let security = CryptoProvider.platform("Security")
  public static let commonCrypto = CryptoProvider.platform("CommonCrypto")
  public static let swiftCrypto = CryptoProvider.package(
    name: "swift-crypto", purl: "pkg:swift/github.com/apple/swift-crypto")
  public static let swiftCertificates = CryptoProvider.package(
    name: "swift-certificates", purl: "pkg:swift/github.com/apple/swift-certificates")
  public static let swiftStandardLibrary = CryptoProvider.platform("Swift standard library")

  // Other languages' standard libraries
  public static let goStandardLibrary = CryptoProvider.platform("Go crypto")
  public static let javaCryptographyArchitecture = CryptoProvider.platform("Java Cryptography Architecture")
  public static let dotNet = CryptoProvider.platform(".NET System.Security.Cryptography")
  public static let pythonStandardLibrary = CryptoProvider.platform("Python standard library")
  public static let nodeCrypto = CryptoProvider.platform("Node.js crypto")
  public static let webCrypto = CryptoProvider.platform("Web Crypto API")
  public static let openSSL = CryptoProvider.platform("OpenSSL")

  // Packages
  public static let goXCrypto = CryptoProvider.package(name: "golang.org/x/crypto", purl: "pkg:golang/golang.org/x/crypto")
  public static let pythonCryptography = CryptoProvider.package(name: "cryptography", purl: "pkg:pypi/cryptography")
  public static let bouncyCastle = CryptoProvider.package(
    name: "Bouncy Castle", purl: "pkg:maven/org.bouncycastle/bcprov-jdk18on")
}
