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
    let oidString = String(describing: oid)
    if let set = MLDSAParameterSet(oid: oidString) { return Algorithms.mlDSA(set) }
    switch oidString {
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

/// Standard curves by their field prime, a and b (hex, no leading zeros, `p:a:b`), for EC keys that
/// spell out their curve parameters instead of naming it. All three must match: brainpool r1 and t1
/// share a prime, and a key may use a standard prime with other coefficients. Generated with
/// `openssl ecparam -name <curve> -param_enc explicit -text`.
let ellipticCurvesByParameters: [String: EllipticCurve] = [
  "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff:ffffffff00000001000000000000000000000000fffffffffffffffffffffffc:5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b":
    .p256,
  "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff:fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc:b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef":
    .p384,
  "1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff:1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc:51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00":
    .p521,
  "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f:0:7": .secp256k1,
  "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377:7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9:26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6":
    .brainpoolP256r1,
  "d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27:3ee30b568fbab0f883ccebd46d3f3bb8a2a73513f5eb79da66190eb085ffa9f492f375a97d860eb4:520883949dfdbc42d3ad198640688a6fe13f41349554b49acc31dccd884539816f5eb4ac8fb1f1a6":
    .brainpoolP320r1,
  "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53:7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826:4a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11":
    .brainpoolP384r1,
  "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3:7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca:3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723":
    .brainpoolP512r1,
]
