import MartletCatalogers
import MartletModel

// Token rules for JavaScript / TypeScript.
// Covers Node.js `crypto` module and Web Crypto API (crypto.subtle.*).

let jsRules: [TokenRule] = nodeCryptoRules + webCryptoRules

private func js(_ spec: AlgorithmSpec, _ fns: Set<CryptoFunction>, _ l: Int, _ p: RelativePath, _ sym: String, _ prov: CryptoProvider) -> CryptoDetection {
  CryptoDetection(assets: [spec.asset(fns, at: occ(p, l, sym), provider: prov)])
}
private func rule(_ pattern: [PatternElement], _ build: @escaping @Sendable ([String], Int, RelativePath) -> CryptoDetection) -> TokenRule {
  TokenRule(pattern: pattern, build: build)
}

// MARK: - Node.js crypto module

private let nodeCryptoRules: [TokenRule] = [
  // crypto.createHash('sha256')
  rule([.id("crypto"), .punct("."), .id("createHash"), .punct("("), .captureString]) { caps, l, p in
    guard let name = caps.first, let hash = jsHashFromName(name) else { return CryptoDetection() }
    return js(Algorithms.hash(hash), [.digest], l, p, "crypto.createHash('\(name)')", Providers.nodeCrypto)
  },

  // crypto.createHmac('sha256', key)
  rule([.id("crypto"), .punct("."), .id("createHmac"), .punct("("), .captureString]) { caps, l, p in
    let hash = caps.first.flatMap(jsHashFromName)
    return js(Algorithms.hmac(hash), [.tag], l, p, "crypto.createHmac('\(caps.first ?? "")')", Providers.nodeCrypto)
  },

  // crypto.createCipheriv('aes-256-gcm', key, iv)
  rule([.id("crypto"), .punct("."), .id("createCipheriv"), .punct("("), .captureString]) { caps, l, p in
    guard let name = caps.first, let spec = jsNodeCipherAlg(name) else { return CryptoDetection() }
    return js(spec, [.encrypt], l, p, "crypto.createCipheriv('\(name)')", Providers.nodeCrypto)
  },
  rule([.id("crypto"), .punct("."), .id("createDecipheriv"), .punct("("), .captureString]) { caps, l, p in
    guard let name = caps.first, let spec = jsNodeCipherAlg(name) else { return CryptoDetection() }
    return js(spec, [.decrypt], l, p, "crypto.createDecipheriv('\(name)')", Providers.nodeCrypto)
  },

  // crypto.createSign('RSA-SHA256') / createVerify — the hash is visible but the key type is not;
  // fall back to unspecified-signature when the name does not identify the key algorithm.
  rule([.id("crypto"), .punct("."), .id("createSign"), .punct("("), .captureString]) { caps, l, p in
    guard let name = caps.first else { return CryptoDetection() }
    return jsSignDetection(name, .sign, l, p, "crypto.createSign('\(name)')")
  },
  rule([.id("crypto"), .punct("."), .id("createVerify"), .punct("("), .captureString]) { caps, l, p in
    guard let name = caps.first else { return CryptoDetection() }
    return jsSignDetection(name, .verify, l, p, "crypto.createVerify('\(name)')")
  },

  // crypto.generateKeyPair('ec', { namedCurve: 'P-256' })
  rule([.id("crypto"), .punct("."), .id("generateKeyPair"), .punct("("), .captureString]) { caps, l, p in
    guard let keyType = caps.first else { return CryptoDetection() }
    return js(jsKeyPairSpec(keyType), [.keygen], l, p, "crypto.generateKeyPair('\(keyType)')", Providers.nodeCrypto)
  },
  rule([.id("crypto"), .punct("."), .id("generateKeyPairSync"), .punct("("), .captureString]) { caps, l, p in
    guard let keyType = caps.first else { return CryptoDetection() }
    return js(jsKeyPairSpec(keyType), [.keygen], l, p, "crypto.generateKeyPairSync('\(keyType)')", Providers.nodeCrypto)
  },

  // crypto.pbkdf2(password, salt, iterations, keylen, 'sha256', cb)
  rule([.id("crypto"), .punct("."), .id("pbkdf2"), .punct("(")]) { _, l, p in
    js(Algorithms.pbkdf2(), [.keyderive], l, p, "crypto.pbkdf2(...)", Providers.nodeCrypto)
  },
  rule([.id("crypto"), .punct("."), .id("pbkdf2Sync"), .punct("(")]) { _, l, p in
    js(Algorithms.pbkdf2(), [.keyderive], l, p, "crypto.pbkdf2Sync(...)", Providers.nodeCrypto)
  },

  // crypto.scrypt(password, salt, length, cb)
  rule([.id("crypto"), .punct("."), .id("scrypt"), .punct("(")]) { _, l, p in
    js(Algorithms.namedKDF("scrypt"), [.keyderive], l, p, "crypto.scrypt(...)", Providers.nodeCrypto)
  },
  rule([.id("crypto"), .punct("."), .id("scryptSync"), .punct("(")]) { _, l, p in
    js(Algorithms.namedKDF("scrypt"), [.keyderive], l, p, "crypto.scryptSync(...)", Providers.nodeCrypto)
  },

  // crypto.randomBytes(32)
  rule([.id("crypto"), .punct("."), .id("randomBytes"), .punct("(")]) { _, l, p in
    js(Algorithms.systemRandom, [.generate], l, p, "crypto.randomBytes(...)", Providers.nodeCrypto)
  },
  rule([.id("crypto"), .punct("."), .id("randomFill"), .punct("(")]) { _, l, p in
    js(Algorithms.systemRandom, [.generate], l, p, "crypto.randomFill(...)", Providers.nodeCrypto)
  },
  rule([.id("crypto"), .punct("."), .id("randomFillSync"), .punct("(")]) { _, l, p in
    js(Algorithms.systemRandom, [.generate], l, p, "crypto.randomFillSync(...)", Providers.nodeCrypto)
  },

  // crypto.getRandomValues(typedArray) — may appear in browser-ported code
  rule([.id("crypto"), .punct("."), .id("getRandomValues")]) { _, l, p in
    js(Algorithms.systemRandom, [.generate], l, p, "crypto.getRandomValues(...)", Providers.webCrypto)
  },
]

// MARK: - Web Crypto API (crypto.subtle.*)

// Web Crypto passes algorithm objects like { name: "AES-GCM", length: 256 }.
// We match the string value of the `name` property.
private let webCryptoRules: [TokenRule] = [
  // subtle.<method>({ name: "ECDSA", namedCurve: "P-256" }, ...) and { name: "AES-GCM", length: 256 }
  rule([.id("subtle"), .punct("."), .captureId, .punct("("), .punct("{"), .id("name"), .punct(":"), .captureString,
        .punct(","), .id("namedCurve"), .punct(":"), .captureString]) { caps, l, p in
    webCryptoAlg(caps[1], method: caps[0], curve: caps[2], path: p, line: l)
  },
  rule([.id("subtle"), .punct("."), .captureId, .punct("("), .punct("{"), .id("name"), .punct(":"), .captureString,
        .punct(","), .id("length"), .punct(":"), .captureNumber]) { caps, l, p in
    // `length` is a key size only when generating a key; for AES-CTR encrypt/decrypt it is the counter width.
    webCryptoAlg(caps[1], method: caps[0], bits: caps[0] == "generateKey" ? Int(caps[2]) : nil, path: p, line: l)
  },
  // subtle.<method>({ name: "..." }, ...)
  rule([.id("subtle"), .punct("."), .captureId, .punct("("), .punct("{"), .id("name"), .punct(":"), .captureString]) { caps, l, p in
    webCryptoAlg(caps[1], method: caps[0], path: p, line: l)
  },
  // subtle.<method>(algorithm-variable-or-string, ...) where the string is the algorithm: digest("SHA-256", data)
  rule([.id("subtle"), .punct("."), .captureId, .punct("("), .captureString]) { caps, l, p in
    webCryptoAlg(caps[1], method: caps[0], path: p, line: l)
  },
  // subtle.importKey("raw", keyData, "AES-GCM", ...)
  rule([.id("subtle"), .punct("."), .id("importKey"), .punct("("), .any, .punct(","), .any, .punct(","), .captureString]) { caps, l, p in
    webCryptoAlg(caps[0], method: "importKey", path: p, line: l)
  },
]

// MARK: - Named imports of the Node crypto module

/// Rewrites a call to a function bound by `import { createHash as h } from "node:crypto"` or
/// `const { createHash: h } = require("crypto")` into `crypto.createHash`, so the rules above match it.
/// shortcut: namespace imports (`import * as c from "crypto"`) are not resolved, add when a fixture needs them.
@Sendable func resolveNodeCryptoImports(_ tokens: [Token]) -> [Token] {
  var bound: [String: String] = [:]  // local name -> exported name
  for i in tokens.indices {
    guard case .string(let module) = tokens[i].kind, module == "crypto" || module == "node:crypto" else { continue }
    // `} from "crypto"` or `} = require("crypto")`
    var close = i - 1
    if close >= 0, tokens[close].text == "from" { close -= 1 }
    else if close >= 2, tokens[close].text == "(", tokens[close - 1].text == "require", tokens[close - 2].text == "=" { close -= 3 }
    else { continue }
    guard close >= 0, tokens[close].text == "}", let open = tokens[..<close].lastIndex(where: { $0.text == "{" }) else { continue }
    var specifier: [String] = []
    for t in tokens[(open + 1)...close] {
      if t.text == "," || t.text == "}" {
        if let name = specifier.first { bound[specifier.last ?? name] = name }
        specifier = []
      } else if t.kind == .identifier, t.text != "as", t.text != "type" {
        specifier.append(t.text)
      }
    }
  }
  guard !bound.isEmpty else { return tokens }
  var out: [Token] = []
  for (i, t) in tokens.enumerated() {
    let isCall = i + 1 < tokens.count && tokens[i + 1].text == "("
    let isMember = i > 0 && tokens[i - 1].text == "."
    if t.kind == .identifier, isCall, !isMember, let name = bound[t.text] {
      out += [Token(kind: .identifier, text: "crypto", line: t.line), Token(kind: .punctuation, text: ".", line: t.line),
              Token(kind: .identifier, text: name, line: t.line)]
    } else {
      out.append(t)
    }
  }
  return out
}

// MARK: - Helpers

private func jsHashFromName(_ name: String) -> HashAlgorithm? {
  switch name.lowercased().replacingOccurrences(of: "-", with: "").replacingOccurrences(of: "_", with: "") {
  case "md5": return .md5
  case "sha1", "sha": return .sha1
  case "sha224": return .sha224
  case "sha256": return .sha256
  case "sha384": return .sha384
  case "sha512": return .sha512
  case "sha3256": return .sha3_256
  case "sha3384": return .sha3_384
  case "sha3512": return .sha3_512
  default: return nil
  }
}

private func jsNodeCipherAlg(_ name: String) -> AlgorithmSpec? {
  let lower = name.lowercased()
  if lower.contains("aes") {
    let mode: CryptoMode?
    if lower.contains("gcm") { mode = .gcm }
    else if lower.contains("cbc") { mode = .cbc }
    else if lower.contains("ctr") { mode = .ctr }
    else if lower.contains("ecb") { mode = .ecb }
    else if lower.contains("ccm") { mode = .ccm }
    else { mode = nil }
    let bits: Int?
    if lower.contains("256") { bits = 256 }
    else if lower.contains("192") { bits = 192 }
    else if lower.contains("128") { bits = 128 }
    else { bits = nil }
    return Algorithms.aes(bits: bits, mode: mode)
  }
  if lower.contains("chacha20") { return lower.contains("poly1305") ? Algorithms.chaCha20Poly1305 : Algorithms.chaCha20 }
  if lower.contains("des-ede3") || lower.contains("3des") { return Algorithms.tripleDES() }
  if lower.contains("des") { return Algorithms.des() }
  if lower.contains("rc4") { return Algorithms.rc4 }
  return nil
}

// A Node digest alias such as `RSA-SHA256` names the hash but does not establish the key type or padding
// (the key passed to sign/verify does), so the signature stays unspecified and the visible hash is reported.
private func jsSignDetection(_ name: String, _ fn: CryptoFunction, _ l: Int, _ p: RelativePath, _ sym: String) -> CryptoDetection {
  if let spec = jsSignatureAlg(name) { return js(spec, [fn], l, p, sym, Providers.nodeCrypto) }
  var assets = [Algorithms.unspecified(.signature).asset([fn], at: occ(p, l, sym), provider: Providers.nodeCrypto)]
  if let hash = jsSignatureHash(name.lowercased()) {
    assets.append(Algorithms.hash(hash).asset([.digest], at: occ(p, l, sym), provider: Providers.nodeCrypto))
  }
  return CryptoDetection(assets: assets)
}

// Returns nil when the key algorithm is not visible in the name string.
// The caller falls back to Algorithms.unspecified(.signature) so the operation is recorded
// without guessing RSA.
private func jsSignatureHash(_ lower: String) -> HashAlgorithm? {
  if lower.contains("sha512") { return .sha512 }
  if lower.contains("sha384") { return .sha384 }
  if lower.contains("sha256") { return .sha256 }
  if lower.contains("sha1") { return .sha1 }
  return nil
}

private func jsSignatureAlg(_ name: String) -> AlgorithmSpec? {
  let lower = name.lowercased()
  let isEC = lower.contains("ec") || lower.contains("ecdsa")
  let hash = jsSignatureHash(lower)
  if isEC { return Algorithms.ecdsa(hash: hash) }
  if lower.contains("ed25519") { return Algorithms.eddsa(curve: .ed25519) }
  // Key type not visible — return nil so the caller can emit unspecified
  return nil
}

private func jsKeyPairSpec(_ keyType: String) -> AlgorithmSpec {
  switch keyType.lowercased() {
  case "rsa", "rsa-pss": return Algorithms.rsa()
  // A generic EC key: it may serve ECDH as well as ECDSA, so no signing use is inferred.
  case "ec": return Algorithms.ecKey()
  case "ed25519": return Algorithms.eddsa(curve: .ed25519)
  case "ed448": return Algorithms.eddsa(curve: .ed448)
  case "x25519": return Algorithms.ecdh(curve: .x25519)
  case "x448": return Algorithms.ecdh(curve: .x448)
  // dh / dsa / unknown types: key algorithm not representable as a known named spec
  default: return Algorithms.postQuantum(named: keyType) ?? Algorithms.unspecified(.pke)
  }
}

/// The functions a Web Crypto method performs; nil keeps the algorithm's own default.
private func webCryptoFunctions(_ method: String) -> Set<CryptoFunction>? {
  switch method {
  case "encrypt", "wrapKey": [.encrypt]
  case "decrypt", "unwrapKey": [.decrypt]
  case "sign": [.sign]
  case "verify": [.verify]
  case "generateKey": [.keygen]
  case "deriveKey", "deriveBits": [.keyderive]
  case "digest": [.digest]
  case "encapsulateKey", "encapsulateBits": [.encapsulate]
  case "decapsulateKey", "decapsulateBits": [.decapsulate]
  default: nil
  }
}

private let webCryptoCurves: [String: EllipticCurve] = ["P-256": .p256, "P-384": .p384, "P-521": .p521]

private func webCryptoAlg(
  _ name: String, method: String, curve curveName: String? = nil, bits: Int? = nil, path: RelativePath, line: Int
) -> CryptoDetection {
  guard let (spec, defaults) = webCryptoSpec(name, curve: curveName.flatMap { webCryptoCurves[$0] }, bits: bits)
  else { return CryptoDetection() }
  let symbol = "subtle.\(method)(\"\(name)\")"
  return CryptoDetection(assets: [
    spec.asset(webCryptoFunctions(method) ?? defaults, at: occ(path, line, symbol), provider: Providers.webCrypto)
  ])
}

private func webCryptoSpec(_ name: String, curve: EllipticCurve?, bits: Int?) -> (AlgorithmSpec, Set<CryptoFunction>)? {
  switch name.uppercased() {
  case "AES-GCM": (Algorithms.aes(bits: bits, mode: .gcm), [.encrypt, .decrypt])
  case "AES-CBC": (Algorithms.aes(bits: bits, mode: .cbc), [.encrypt, .decrypt])
  case "AES-CTR": (Algorithms.aes(bits: bits, mode: .ctr), [.encrypt, .decrypt])
  case "AES-KW": (Algorithms.aesKeyWrap(bits: bits), [.encrypt, .decrypt])
  case "HMAC": (Algorithms.hmac(), [.tag])
  case "RSASSA-PKCS1-V1_5": (Algorithms.rsaSignature(pss: false), [.sign, .verify])
  case "RSA-PSS": (Algorithms.rsaSignature(pss: true), [.sign, .verify])
  case "RSA-OAEP": (Algorithms.rsaEncryption(padding: .oaep), [.encrypt, .decrypt])
  case "ECDSA": (Algorithms.ecdsa(curve: curve), [.sign, .verify])
  case "ECDH": (Algorithms.ecdh(curve: curve), [.keyderive])
  case "ED25519": (Algorithms.eddsa(curve: .ed25519), [.sign, .verify])
  case "X25519": (Algorithms.ecdh(curve: .x25519), [.keyderive])
  case "PBKDF2": (Algorithms.pbkdf2(), [.keyderive])
  case "HKDF": (Algorithms.hkdf(), [.keyderive])
  case "SHA-1": (Algorithms.hash(.sha1), [.digest])
  case "SHA-256": (Algorithms.hash(.sha256), [.digest])
  case "SHA-384": (Algorithms.hash(.sha384), [.digest])
  case "SHA-512": (Algorithms.hash(.sha512), [.digest])
  default: Algorithms.postQuantum(named: name).map { ($0, $0.properties.primitive == .signature ? [.sign, .verify] : [.encapsulate, .decapsulate]) }
  }
}

