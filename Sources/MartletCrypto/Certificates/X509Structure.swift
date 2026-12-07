import Foundation
import SwiftASN1
import X509

/// The fields of an X.509 certificate an inventory needs, read from its structure alone.
///
/// `X509.Certificate` validates as it parses and refuses certificates that are common in practice, such
/// as RSASSA-PSS signatures with parameters and EC keys with explicit curve parameters (both used by
/// ICAO CSCAs). An inventory has to list those too, so this reads the DER without judging it.
struct X509Structure {
  let subject: DistinguishedName
  let issuer: DistinguishedName
  let notValidBefore: Date?
  let notValidAfter: Date?
  /// nil when the algorithm is not one Martlet names.
  let signatureAlgorithm: AlgorithmSpec?
  /// The full SubjectPublicKeyInfo TLV.
  let subjectPublicKeyInfo: [UInt8]

  /// nil when `der` is not shaped like a certificate:
  /// `SEQUENCE { tbsCertificate SEQUENCE, signatureAlgorithm SEQUENCE, signature BIT STRING }`.
  init?(der: [UInt8]) {
    guard let root = try? DER.parse(der), case .constructed(let top) = root.content else { return nil }
    let parts = Array(top)
    guard parts.count == 3, parts[2].identifier == .bitString, case .constructed(let tbsNodes) = parts[0].content
    else { return nil }
    var tbs = Array(tbsNodes)
    // version [0] EXPLICIT is optional.
    if let first = tbs.first, first.identifier.tagClass == .contextSpecific, first.identifier.tagNumber == 0 {
      tbs.removeFirst()
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    guard tbs.count >= 6,
      let issuer = try? DistinguishedName(derEncoded: tbs[2]),
      let subject = try? DistinguishedName(derEncoded: tbs[4]),
      case .constructed(let validity) = tbs[3].content
    else { return nil }
    let times = Array(validity)
    self.issuer = issuer
    self.subject = subject
    notValidBefore = times.first.flatMap(Self.date)
    notValidAfter = times.dropFirst().first.flatMap(Self.date)
    signatureAlgorithm = Self.signatureAlgorithm(parts[1])
    subjectPublicKeyInfo = Array(tbs[5].encodedBytes)
  }

  /// A signature AlgorithmIdentifier, as in a certificate or a CSR.
  static func signatureAlgorithm(_ node: ASN1Node) -> AlgorithmSpec? {
    guard case .constructed(let children) = node.content else { return nil }
    let parts = Array(children)
    guard let oidNode = parts.first,
      let oid = try? ASN1ObjectIdentifier(derEncoded: oidNode, withIdentifier: .objectIdentifier)
    else { return nil }
    switch String(describing: oid) {
    case "1.2.840.113549.1.1.4": return Algorithms.rsaSignature(pss: false, hash: .md5)
    case "1.2.840.113549.1.1.5": return Algorithms.rsaSignature(pss: false, hash: .sha1)
    case "1.2.840.113549.1.1.14": return Algorithms.rsaSignature(pss: false, hash: .sha224)
    case "1.2.840.113549.1.1.11": return Algorithms.rsaSignature(pss: false, hash: .sha256)
    case "1.2.840.113549.1.1.12": return Algorithms.rsaSignature(pss: false, hash: .sha384)
    case "1.2.840.113549.1.1.13": return Algorithms.rsaSignature(pss: false, hash: .sha512)
    case "1.2.840.113549.1.1.10": return Algorithms.rsaSignature(pss: true, hash: pssHash(parts.dropFirst().first))
    case "1.2.840.10045.4.1": return Algorithms.ecdsa(hash: .sha1)
    case "1.2.840.10045.4.3.1": return Algorithms.ecdsa(hash: .sha224)
    case "1.2.840.10045.4.3.2": return Algorithms.ecdsa(hash: .sha256)
    case "1.2.840.10045.4.3.3": return Algorithms.ecdsa(hash: .sha384)
    case "1.2.840.10045.4.3.4": return Algorithms.ecdsa(hash: .sha512)
    case "1.3.101.112": return Algorithms.eddsa(curve: .ed25519)
    case "1.3.101.113": return Algorithms.eddsa(curve: .ed448)
    default: return nil
    }
  }

  /// RSASSA-PSS-params `hashAlgorithm [0]`, which defaults to SHA-1 (RFC 4055).
  private static func pssHash(_ params: ASN1Node?) -> HashAlgorithm? {
    guard let params, case .constructed(let fields) = params.content else { return .sha1 }
    guard let tagged = fields.first(where: { $0.identifier.tagClass == .contextSpecific && $0.identifier.tagNumber == 0 })
    else { return .sha1 }
    guard case .constructed(let inner) = tagged.content, let algorithm = Array(inner).first,
      case .constructed(let algorithmFields) = algorithm.content, let oidNode = Array(algorithmFields).first,
      let oid = try? ASN1ObjectIdentifier(derEncoded: oidNode, withIdentifier: .objectIdentifier)
    else { return nil }
    return HashAlgorithm.allCases.first { $0.oid == String(describing: oid) }
  }

  /// UTCTime or GeneralizedTime as a UTC date.
  private static func date(_ node: ASN1Node) -> Date? {
    let fields: (Int, Int, Int, Int, Int, Int)
    if let t = try? UTCTime(derEncoded: node) {
      fields = (t.year, t.month, t.day, t.hours, t.minutes, t.seconds)
    } else if let t = try? GeneralizedTime(derEncoded: node) {
      fields = (t.year, t.month, t.day, t.hours, t.minutes, t.seconds)
    } else {
      return nil
    }
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: "UTC")!
    return calendar.date(
      from: DateComponents(
        year: fields.0, month: fields.1, day: fields.2, hour: fields.3, minute: fields.4, second: fields.5))
  }
}

/// Standard curves by their field prime (hex, no leading zeros), for EC keys that spell out their curve
/// parameters instead of naming it.
/// Caution: brainpool r1 and t1 variants share the same prime; use `brainpoolR1ACoefficients` to
/// confirm r1 vs t1 by checking the curve's a coefficient before accepting the lookup result.
let ellipticCurvesByPrime: [String: EllipticCurve] = [
  "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff": .p256,
  "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff": .p384,
  "1" + String(repeating: "f", count: 130): .p521,
  "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f": .secp256k1,
  "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377": .brainpoolP256r1,
  "d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27": .brainpoolP320r1,
  "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53":
    .brainpoolP384r1,
  "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3":
    .brainpoolP512r1,
]

/// a coefficients of brainpool r1 curves (RFC 5639), hex, no leading zeros.
/// A brainpool curve whose prime matches but whose a does NOT match is a t1 variant.
let brainpoolR1ACoefficients: [EllipticCurve: String] = [
  .brainpoolP256r1: "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
  .brainpoolP320r1: "3ee30b568fbab0f883ccebd46d3f3bb8a2a73513f5eb79da66190eb085ffa9f492f375a97d860eb4",
  .brainpoolP384r1: "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
  .brainpoolP512r1:
    "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
]
