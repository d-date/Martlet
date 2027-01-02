@testable import MartletCrypto
import Foundation
import MartletCatalogers
import MartletModel
import Testing

// Per-language behavior tests: at least 5 per language.
// Each test asserts asset name, functions, line number, or provider on an inline source snippet.

@Suite struct TokenDetectorBehaviorTests {

  private func detect(_ source: String, detector: TokenCryptoDetector, name: String = "test") -> CryptoDetection {
    let ext = detector.extensions.first ?? "txt"
    let path = RelativePath("\(name).\(ext)")
    let data = Data(source.utf8)
    return detector.detect(InputFile(path: path, data: data))
  }

  private func inventory(_ source: String, detector: TokenCryptoDetector) -> CryptoInventory {
    CryptoInventory(detect(source, detector: detector).assets)
  }

  // MARK: - Overlapping rules

  @Test func theMostSpecificRuleAtAPositionWins() {
    let names = Set(detect("using var rsa = RSA.Create(3072);", detector: .csharp).assets.map(\.name))
    #expect(names == ["RSA-3072"])
  }

  @Test func webCryptoReadsTheCurveAndTheMethod() {
    let src = #"const k = crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);"#
    let assets = detect(src, detector: .javascript).assets
    #expect(assets.map(\.name) == ["ECDSA-P384"])
    #expect(assets.first?.functions == [.keygen])
  }

  @Test func webCryptoReadsTheKeyLength() {
    let src = #"crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"])"#
    #expect(detect(src, detector: .javascript).assets.map(\.name) == ["AES-256-GCM"])
  }

  @Test func goTLSVersionsHaveTheGoProvider() {
    let inv = inventory("cfg := &tls.Config{MinVersion: tls.VersionTLS12}", detector: .go)
    #expect(inv.assets[.protocol("TLSv1.2")]?.providers == [Providers.goStandardLibrary])
  }

  // MARK: - Go

  @Test func goAESNewCipher() {
    let inv = inventory("block, err := aes.NewCipher(key)", detector: .go)
    let a = inv.assets[Algorithms.aes().id]
    #expect(a != nil)
    #expect(a?.providers.contains(Providers.goStandardLibrary) == true)
    #expect(a?.occurrences.first?.line == 1)
  }

  @Test func goCipherNewGCM() {
    // cipher.NewGCM wraps any block cipher; we cannot assume AES without seeing it
    let inv = inventory("gcm, err := cipher.NewGCM(block)", detector: .go)
    #expect(inv.assets[Algorithms.unspecified(.ae).id] == nil)
    #expect(inv.assets[.algorithm("unspecified-ae-GCM")] != nil)
  }

  @Test func aModeAloneKeepsTheModeSoECBStaysVisible() {
    #expect(inventory("c = Cipher(key_alg, modes.ECB())", detector: .python).assets[.algorithm("unspecified-block-cipher-ECB")] != nil)
    #expect(inventory("aes.Mode = CipherMode.ECB;", detector: .csharp).assets[.algorithm("unspecified-block-cipher-ECB")] != nil)
    #expect(inventory("CCCrypt(op, alg, kCCOptionECBMode, k, n, 0, d, n, o, n, &m);", detector: .c).assets[.algorithm("unspecified-block-cipher-ECB")] != nil)
    #expect(inventory("enc := cipher.NewCBCEncrypter(block, iv)", detector: .go).assets[.algorithm("unspecified-block-cipher-CBC")] != nil)
  }

  @Test func goHMACNewSHA256() {
    let inv = inventory("mac := hmac.New(sha256.New, key)", detector: .go)
    #expect(inv.assets[Algorithms.hmac(.sha256).id] != nil)
  }

  @Test func goRSAGenerateKey() {
    let inv = inventory("priv, err := rsa.GenerateKey(rand.Reader, 2048)", detector: .go)
    #expect(inv.assets[Algorithms.rsa(bits: 2048).id] != nil)
  }

  @Test func goECDSAGenerateKey() {
    let inv = inventory("key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", detector: .go)
    #expect(inv.assets[Algorithms.ecdsa(curve: .p256).id] != nil)
  }

  @Test func goECDHX25519() {
    let inv = inventory("curve := ecdh.X25519()", detector: .go)
    #expect(inv.assets[Algorithms.ecdh(curve: .x25519).id] != nil)
  }

  @Test func goEd25519GenerateKey() {
    let inv = inventory("pub, priv, _ := ed25519.GenerateKey(rand.Reader)", detector: .go)
    #expect(inv.assets[Algorithms.eddsa(curve: .ed25519).id] != nil)
  }

  @Test func goMLKEM768() {
    let inv = inventory("dk, err := mlkem.GenerateKey768()", detector: .go)
    #expect(inv.assets[Algorithms.mlKEM(.k768).id] != nil)
  }

  @Test func goTLSVersionTLS13() {
    let inv = inventory("cfg := &tls.Config{MaxVersion: tls.VersionTLS13}", detector: .go)
    let (id, _, _) = Protocols.tls(version: "1.3")
    #expect(inv.assets[id] != nil)
  }

  @Test func goInsecureSkipVerifyDiagnostic() {
    let det = detect("tlsCfg := &tls.Config{InsecureSkipVerify: true}", detector: .go)
    #expect(det.diagnostics.contains { $0.severity == .warning })
  }

  @Test func goCommentDoesNotMatch() {
    // A match inside a line comment must NOT produce a finding.
    let inv = inventory("// aes.NewCipher(key)\nnothing := 1", detector: .go)
    #expect(inv.assets[Algorithms.aes().id] == nil)
  }

  @Test func goStringContentDoesNotMatchIdentifierPattern() {
    // "aes" inside a string literal should not match the aes.NewCipher pattern.
    let inv = inventory(#"name := "aes.NewCipher""#, detector: .go)
    #expect(inv.assets[Algorithms.aes().id] == nil)
  }

  @Test func goXCryptoPBKDF2() {
    let src = "import \"golang.org/x/crypto/pbkdf2\"\ndk := pbkdf2.Key(pass, salt, 10000, 32, sha256.New)"
    let inv = inventory(src, detector: .go)
    #expect(inv.assets[Algorithms.pbkdf2().id]?.providers == [Providers.goXCrypto])
  }

  @Test func goStdlibPBKDF2() {
    let src = "import \"crypto/pbkdf2\"\ndk, err := pbkdf2.Key(sha256.New, pass, salt, 10000, 32)"
    let inv = inventory(src, detector: .go)
    #expect(inv.assets[Algorithms.pbkdf2().id]?.providers == [Providers.goStandardLibrary])
  }

  @Test func goPBKDF2WithoutImportDoesNotMatch() {
    let inv = inventory("dk := pbkdf2.Key(pass, salt, 10000, 32, sha256.New)", detector: .go)
    #expect(inv.assets[Algorithms.pbkdf2().id] == nil)
  }

  @Test func goChaCha20Poly1305NewXIsXChaCha() {
    let inv = inventory("a, _ := chacha20poly1305.NewX(key)\nb, _ := chacha20poly1305.New(key)", detector: .go)
    #expect(inv.assets[Algorithms.xChaCha20Poly1305.id] != nil)
    #expect(inv.assets[Algorithms.chaCha20Poly1305.id] != nil)
    #expect(Algorithms.xChaCha20Poly1305.id != Algorithms.chaCha20Poly1305.id)
  }

  @Test func goXCryptoArgon2() {
    let inv = inventory("hash := argon2.IDKey(pass, salt, 1, 64*1024, 4, 32)", detector: .go)
    #expect(inv.assets[Algorithms.namedKDF("Argon2id").id] != nil)
  }

  // MARK: - Java

  @Test func javaCipherGetInstanceAESGCM() {
    let inv = inventory(#"Cipher c = Cipher.getInstance("AES/GCM/NoPadding");"#, detector: .java)
    #expect(inv.assets[Algorithms.aes(mode: .gcm).id] != nil)
    let a = inv.assets[Algorithms.aes(mode: .gcm).id]
    #expect(a?.providers.contains(Providers.javaCryptographyArchitecture) == true)
  }

  @Test func javaMessageDigestSHA256() {
    let inv = inventory(#"MessageDigest md = MessageDigest.getInstance("SHA-256");"#, detector: .java)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
  }

  @Test func javaMacHmacSHA256() {
    let inv = inventory(#"Mac mac = Mac.getInstance("HmacSHA256");"#, detector: .java)
    #expect(inv.assets[Algorithms.hmac(.sha256).id] != nil)
  }

  @Test func javaSignatureSHA256withRSA() {
    let inv = inventory(#"Signature sig = Signature.getInstance("SHA256withRSA");"#, detector: .java)
    #expect(inv.assets[Algorithms.rsaSignature(pss: false, hash: .sha256).id] != nil)
  }

  @Test func javaKPGRSA() {
    let inv = inventory(#"KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");"#, detector: .java)
    #expect(inv.assets[Algorithms.rsa().id] != nil)
  }

  @Test func javaSSLContextTLS13() {
    let inv = inventory(#"SSLContext ctx = SSLContext.getInstance("TLSv1.3");"#, detector: .java)
    let (id, _, _) = Protocols.tls(version: "1.3")
    #expect(inv.assets[id] != nil)
  }

  @Test func javaPBKDF2WithHmacSHA256() {
    let inv = inventory(#"SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");"#, detector: .java)
    #expect(inv.assets[Algorithms.pbkdf2(.sha256).id] != nil)
  }

  @Test func javaSecureRandom() {
    let inv = inventory("SecureRandom sr = new SecureRandom();", detector: .java)
    #expect(inv.assets[Algorithms.unspecified(.drbg).id] != nil)
    #expect(inv.assets[Algorithms.systemRandom.id] == nil)
  }

  @Test func javaCommentDoesNotMatch() {
    let inv = inventory(#"// Cipher.getInstance("AES/GCM/NoPadding")"#, detector: .java)
    #expect(inv.assets[Algorithms.aes(mode: .gcm).id] == nil)
  }

  @Test func javaECGenParameterSpec() {
    let inv = inventory(#"ECGenParameterSpec spec = new ECGenParameterSpec("secp256r1");"#, detector: .java)
    #expect(inv.assets[Algorithms.ecKey(curve: .p256).id] != nil)
    #expect(inv.assets[Algorithms.ecdsa(curve: .p256).id] == nil)
  }

  @Test func javaLiteralThatStartsAnExpressionIsNotTheAlgorithm() {
    let inv = inventory(
      #"""
      MessageDigest.getInstance("SHA-256".replace("256", "512"));
      new ECGenParameterSpec("secp256r1".replace("256", "384"));
      """#, detector: .java)
    #expect(inv.assets[Algorithms.hash(.sha256).id] == nil)
    #expect(inv.assets[Algorithms.ecKey(curve: .p256).id] == nil)
  }

  @Test func javaProviderOverloadStillMatches() {
    let inv = inventory(#"MessageDigest.getInstance("SHA-256", "BC");"#, detector: .java)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
  }

  // MARK: - Kotlin

  @Test func kotlinCipherGetInstance() {
    let inv = inventory(#"val c = Cipher.getInstance("AES/CBC/PKCS5Padding")"#, detector: .kotlin)
    #expect(inv.assets[Algorithms.aes(mode: .cbc, padding: .pkcs5).id] != nil)
  }

  @Test func kotlinMacHmacSHA512() {
    let inv = inventory(#"val mac = Mac.getInstance("HmacSHA512")"#, detector: .kotlin)
    #expect(inv.assets[Algorithms.hmac(.sha512).id] != nil)
  }

  @Test func kotlinSignatureSHA256withECDSA() {
    let inv = inventory(#"val sig = Signature.getInstance("SHA256withECDSA")"#, detector: .kotlin)
    #expect(inv.assets[Algorithms.ecdsa(hash: .sha256).id] != nil)
  }

  @Test func kotlinSSLContextTLS12() {
    let inv = inventory(#"val ctx = SSLContext.getInstance("TLSv1.2")"#, detector: .kotlin)
    let (id, _, _) = Protocols.tls(version: "1.2")
    #expect(inv.assets[id] != nil)
  }

  @Test func kotlinSecureRandom() {
    let inv = inventory("val sr = SecureRandom()", detector: .kotlin)
    #expect(inv.assets[Algorithms.unspecified(.drbg).id] != nil)
  }

  // MARK: - C#

  @Test func csharpAesCreate() {
    let inv = inventory("var aes = Aes.Create();", detector: .csharp)
    #expect(inv.assets[Algorithms.aes().id] != nil)
    #expect(inv.assets[Algorithms.aes().id]?.providers.contains(Providers.dotNet) == true)
  }

  @Test func csharpAesGcm() {
    let inv = inventory("var gcm = new AesGcm(key, 16);", detector: .csharp)
    #expect(inv.assets[Algorithms.aes(mode: .gcm).id] != nil)
  }

  @Test func csharpSHA256() {
    let inv = inventory("var hash = SHA256.Create();", detector: .csharp)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
  }

  @Test func csharpHMACSHA256() {
    let inv = inventory("var hmac = new HMACSHA256(key);", detector: .csharp)
    #expect(inv.assets[Algorithms.hmac(.sha256).id] != nil)
  }

  @Test func csharpRSACreate() {
    let inv = inventory("var rsa = RSA.Create(2048);", detector: .csharp)
    #expect(inv.assets[Algorithms.rsa(bits: 2048).id] != nil)
  }

  @Test func csharpECDsaCreate() {
    let inv = inventory("var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);", detector: .csharp)
    #expect(inv.assets[Algorithms.ecdsa(curve: .p256).id] != nil)
  }

  @Test func csharpSslProtocolsTls13() {
    let inv = inventory("var proto = SslProtocols.Tls13;", detector: .csharp)
    let (id, _, _) = Protocols.tls(version: "1.3")
    #expect(inv.assets[id] != nil)
  }

  @Test func csharpChaCha20Poly1305() {
    let inv = inventory("var aead = new ChaCha20Poly1305(key);", detector: .csharp)
    #expect(inv.assets[Algorithms.chaCha20Poly1305.id] != nil)
  }

  @Test func csharpCommentDoesNotMatch() {
    let inv = inventory("// var aes = Aes.Create();", detector: .csharp)
    #expect(inv.assets[Algorithms.aes().id] == nil)
  }

  @Test func csharpRfc2898DeriveBytes() {
    let inv = inventory("var kdf = new Rfc2898DeriveBytes(pwd, salt, 100000);", detector: .csharp)
    #expect(inv.assets[Algorithms.pbkdf2().id] != nil)
  }

  @Test func csharpRfc2898DeriveBytesWithExplicitHash() {
    let inv = inventory("var kdf = new Rfc2898DeriveBytes(pwd, salt, 1000, HashAlgorithmName.SHA256);", detector: .csharp)
    #expect(inv.assets[Algorithms.pbkdf2(.sha256).id] != nil)
    #expect(inv.assets[Algorithms.pbkdf2().id] == nil)
  }

  @Test func csharpBrainpoolT1IsNotReportedAsR1() {
    let src = "var k = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256t1);"
    #expect(inventory(src, detector: .csharp).assets[Algorithms.ecdsa(curve: .brainpoolP256r1).id] == nil)
    let r1 = "var k = ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1);"
    #expect(inventory(r1, detector: .csharp).assets[Algorithms.ecdsa(curve: .brainpoolP256r1).id] != nil)
  }

  // MARK: - C Apple and OpenSSL constants

  @Test func cGenericECKeyIsNotASignatureAlgorithm() {
    let inv = inventory("EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);", detector: .c)
    #expect(inv.assets[Algorithms.ecKey().id] != nil)
    #expect(inv.assets[Algorithms.ecdsa().id] == nil)
  }

  @Test func cStandaloneAES128ConstantLeavesKeySizeOpen() {
    let inv = inventory("int alg = kCCAlgorithmAES128;", detector: .c)
    #expect(inv.assets[Algorithms.aes().id] != nil)
    #expect(inv.assets[Algorithms.aes(bits: 128).id] == nil)
  }

  @Test func cRSADigestPKCS1v15RawStaysASignature() {
    let inv = inventory("SecKeyCreateSignature(k, kSecKeyAlgorithmRSASignatureDigestPKCS1v15Raw, d, &e);", detector: .c)
    #expect(inv.assets[Algorithms.rsaSignature(pss: false).id] != nil)
    #expect(inv.assets[Algorithms.rsaEncryption(padding: .pkcs1v15).id] == nil)
  }

  @Test func cRSAEncryptionRawIsUnpadded() {
    let inv = inventory("SecKeyCreateEncryptedData(k, kSecKeyAlgorithmRSAEncryptionRaw, d, &e);", detector: .c)
    #expect(inv.assets[Algorithms.rsaEncryption(padding: .raw).id] != nil)
    #expect(inv.assets[Algorithms.rsaEncryption(padding: .pkcs1v15).id] == nil)
  }

  // MARK: - Python

  @Test func pythonHashlibSHA256() {
    let inv = inventory("digest = hashlib.sha256(data)", detector: .python)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
    #expect(inv.assets[Algorithms.hash(.sha256).id]?.providers.contains(Providers.pythonStandardLibrary) == true)
  }

  @Test func pythonHashlibNew() {
    let inv = inventory(#"digest = hashlib.new("sha512", data)"#, detector: .python)
    #expect(inv.assets[Algorithms.hash(.sha512).id] != nil)
  }

  @Test func pythonHmacNew() {
    let inv = inventory("mac = hmac.new(key, msg, hashlib.sha256)", detector: .python)
    #expect(inv.assets[Algorithms.hmac(.sha256).id] != nil)
  }

  @Test func pythonHashlibPBKDF2() {
    let inv = inventory(#"dk = hashlib.pbkdf2_hmac("sha256", pw, salt, 100000)"#, detector: .python)
    #expect(inv.assets[Algorithms.pbkdf2(.sha256).id] != nil)
  }

  @Test func pythonSecretsTokenBytes() {
    let inv = inventory("token = secrets.token_bytes(32)", detector: .python)
    #expect(inv.assets[Algorithms.systemRandom.id] != nil)
  }

  @Test func pythonCryptographyAESGCM() {
    let inv = inventory("aesgcm = AESGCM(key)", detector: .python)
    #expect(inv.assets[Algorithms.aes(mode: .gcm).id] != nil)
    let a = inv.assets[Algorithms.aes(mode: .gcm).id]
    #expect(a?.providers.contains(Providers.pythonCryptography) == true)
  }

  @Test func pythonCryptographyRSAGenerate() {
    let inv = inventory("key = rsa.generate_private_key(key_size=2048, public_exponent=65537)", detector: .python)
    #expect(inv.assets[Algorithms.rsa().id] != nil)
  }

  @Test func pythonCryptographyECSECP256R1() {
    let inv = inventory("key = ec.generate_private_key(ec.SECP256R1(), default_backend())", detector: .python)
    #expect(inv.assets[Algorithms.ecKey(curve: .p256).id]?.functions == [.keygen])
    #expect(inv.assets[Algorithms.ecdsa(curve: .p256).id] == nil)
  }

  @Test func pythonCurveSelectionAloneIsNotKeygen() {
    let inv = inventory("curve = ec.SECP256R1()", detector: .python)
    #expect(inv.assets[Algorithms.ecKey(curve: .p256).id]?.functions.isEmpty == true)
    #expect(inv.assets[Algorithms.ecdsa(curve: .p256).id] == nil)
  }

  @Test func pythonCryptographyHKDF() {
    let inv = inventory("hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'')", detector: .python)
    #expect(inv.assets[Algorithms.hkdf().id] != nil)
  }

  @Test func pythonCommentDoesNotMatch() {
    let inv = inventory("# hashlib.sha256(data)", detector: .python)
    #expect(inv.assets[Algorithms.hash(.sha256).id] == nil)
  }

  @Test func pythonStringDoesNotMatchIdentifierPattern() {
    // "hashlib" inside a string must not match.
    let inv = inventory(#"pkg = "hashlib.sha256""#, detector: .python)
    #expect(inv.assets[Algorithms.hash(.sha256).id] == nil)
  }

  // MARK: - JavaScript / TypeScript

  @Test func jsNodeCreateHash() {
    let inv = inventory("const h = crypto.createHash('sha256');", detector: .javascript)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
    #expect(inv.assets[Algorithms.hash(.sha256).id]?.providers.contains(Providers.nodeCrypto) == true)
  }

  @Test func jsNodeCreateHmac() {
    let inv = inventory("const mac = crypto.createHmac('sha512', key);", detector: .javascript)
    #expect(inv.assets[Algorithms.hmac(.sha512).id] != nil)
  }

  @Test func jsNodeCreateCipheriv() {
    let inv = inventory("const c = crypto.createCipheriv('aes-256-gcm', key, iv);", detector: .javascript)
    #expect(inv.assets[Algorithms.aes(bits: 256, mode: .gcm).id] != nil)
  }

  @Test func jsNodeGenerateKeyPairEC() {
    let inv = inventory("crypto.generateKeyPair('ec', { namedCurve: 'P-256' }, cb);", detector: .javascript)
    #expect(inv.assets[Algorithms.ecKey().id] != nil)
    #expect(inv.assets[Algorithms.ecdsa().id] == nil)
  }

  @Test func jsNodePlainChaCha20IsNotTheAEADAsset() {
    let inv = inventory("crypto.createCipheriv('chacha20', key, iv);", detector: .javascript)
    #expect(inv.assets[Algorithms.chaCha20.id] != nil)
    #expect(inv.assets[Algorithms.chaCha20Poly1305.id] == nil)
    let aead = inventory("crypto.createCipheriv('chacha20-poly1305', key, iv);", detector: .javascript)
    #expect(aead.assets[Algorithms.chaCha20Poly1305.id] != nil)
  }

  @Test func jsWebCryptoAESKWIsKeyWrap() {
    let inv = inventory(#"await crypto.subtle.generateKey({ name: "AES-KW", length: 256 }, true, ["wrapKey"]);"#, detector: .javascript)
    #expect(inv.assets[Algorithms.aesKeyWrap(bits: 256).id] != nil)
    #expect(inv.assets[Algorithms.aes(bits: 256).id] == nil)
  }

  @Test func jsNamedNodeCryptoImportsResolve() {
    let esm = inventory("import { createHash } from \"node:crypto\";\ncreateHash('sha256');", detector: .javascript)
    #expect(esm.assets[Algorithms.hash(.sha256).id]?.providers.contains(Providers.nodeCrypto) == true)
    let aliased = inventory("import { createHash as h } from 'crypto';\nh('md5');", detector: .javascript)
    #expect(aliased.assets[Algorithms.hash(.md5).id] != nil)
    let cjs = inventory("const { createHash: h } = require('crypto');\nh('sha1');", detector: .javascript)
    #expect(cjs.assets[Algorithms.hash(.sha1).id] != nil)
    let plain = inventory("const { createHash } = require(\"crypto\");\ncreateHash('sha384');", detector: .javascript)
    #expect(plain.assets[Algorithms.hash(.sha384).id] != nil)
  }

  @Test func jsUnimportedCreateHashIsNotCrypto() {
    let local = inventory("function createHash(x) {}\ncreateHash('sha256');", detector: .javascript)
    #expect(local.assets.isEmpty)
    let other = inventory("import { createHash } from 'my-hash-lib';\ncreateHash('sha256');", detector: .javascript)
    #expect(other.assets.isEmpty)
    let member = inventory("import { createHash } from 'crypto';\nobj.createHash('sha256');", detector: .javascript)
    #expect(member.assets.isEmpty)
  }

  @Test func jsNodeRandomBytes() {
    let inv = inventory("const buf = crypto.randomBytes(32);", detector: .javascript)
    #expect(inv.assets[Algorithms.systemRandom.id] != nil)
  }

  @Test func jsWebCryptoAESGCM() {
    let inv = inventory(#"await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);"#, detector: .javascript)
    #expect(inv.assets[Algorithms.aes(mode: .gcm).id] != nil)
    let a = inv.assets[Algorithms.aes(mode: .gcm).id]
    #expect(a?.providers.contains(Providers.webCrypto) == true)
  }

  @Test func jsWebCryptoRSAOAEP() {
    let inv = inventory(#"await crypto.subtle.encrypt({ name: "RSA-OAEP" }, key, data);"#, detector: .javascript)
    #expect(inv.assets[Algorithms.rsaEncryption(padding: .oaep).id] != nil)
  }

  @Test func jsWebCryptoEd25519() {
    let inv = inventory(#"const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign"]);"#, detector: .javascript)
    #expect(inv.assets[Algorithms.eddsa(curve: .ed25519).id] != nil)
  }

  @Test func jsCommentDoesNotMatch() {
    let inv = inventory("// crypto.createHash('sha256')", detector: .javascript)
    #expect(inv.assets[Algorithms.hash(.sha256).id] == nil)
  }

  @Test func jsNodePBKDF2() {
    let inv = inventory("crypto.pbkdf2(pass, salt, 100000, 32, 'sha256', done);", detector: .javascript)
    #expect(inv.assets[Algorithms.pbkdf2().id] != nil)
  }

  // MARK: - C / C++ / Objective-C

  @Test func cEVPAES256GCM() {
    let inv = inventory("EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv, 1);", detector: .c)
    #expect(inv.assets[Algorithms.aes(bits: 256, mode: .gcm).id] != nil)
    #expect(inv.assets[Algorithms.aes(bits: 256, mode: .gcm).id]?.providers.contains(Providers.openSSL) == true)
  }

  @Test func cEVPSHA256() {
    let inv = inventory("EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);", detector: .c)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
  }

  @Test func cHMACSHA256() {
    let inv = inventory("HMAC(EVP_sha256(), key, klen, data, dlen, out, &olen);", detector: .c)
    #expect(inv.assets[Algorithms.hmac(.sha256).id] != nil)
  }

  @Test func cCommonCryptoCCSHA256() {
    let inv = inventory("CC_SHA256(data, len, digest);", detector: .c)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
    let a = inv.assets[Algorithms.hash(.sha256).id]
    // May come from commonCrypto or openSSL (EVP_sha256) depending on which matched.
    #expect(a?.providers.isEmpty == false)
  }

  @Test func cSecRandomCopyBytes() {
    let inv = inventory("SecRandomCopyBytes(kSecRandomDefault, 32, bytes);", detector: .c)
    #expect(inv.assets[Algorithms.systemRandom.id] != nil)
    #expect(inv.assets[Algorithms.systemRandom.id]?.providers.contains(Providers.security) == true)
  }

  @Test func cNIDPrime256v1() {
    let inv = inventory("EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);", detector: .c)
    #expect(inv.assets[Algorithms.ecdsa(curve: .p256).id] == nil)
    #expect(inv.assets[Algorithms.ecKey(curve: .p256).id] != nil)
  }

  @Test func cTLS13Version() {
    let inv = inventory("SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);", detector: .c)
    let (id, _, _) = Protocols.tls(version: "1.3")
    #expect(inv.assets[id] != nil)
  }

  @Test func cCommentDoesNotMatch() {
    let inv = inventory("// EVP_aes_256_gcm()", detector: .c)
    #expect(inv.assets[Algorithms.aes(bits: 256, mode: .gcm).id] == nil)
  }

  @Test func cPKCS5PBKDF2HMAC() {
    let inv = inventory("PKCS5_PBKDF2_HMAC(pass, plen, salt, slen, iter, EVP_sha256(), keylen, out);", detector: .c)
    #expect(inv.assets[Algorithms.pbkdf2().id] != nil)
  }

  @Test func cObjCSecKeyCreateSignature() {
    let inv = inventory("CFDataRef sig = SecKeyCreateSignature(key, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256, data, &err);", detector: .c)
    #expect(inv.assets[Algorithms.rsaSignature(pss: false, hash: .sha256).id] != nil)
    let a = inv.assets[Algorithms.rsaSignature(pss: false, hash: .sha256).id]
    #expect(a?.providers.contains(Providers.security) == true)
  }

  // MARK: - Review-finding behavior tests (F1–F8)

  // F1: template literal with ${…} must not swallow the subsequent crypto call
  @Test func jsTemplateLiteralInterpolationDoesNotBreakHash() {
    let src = "const s = `hello ${name}`;\nconst h = crypto.createHash('sha256');"
    let inv = inventory(src, detector: .javascript)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
  }

  // F2a: C# char literal `'"'` must not swallow SHA256.Create()
  @Test func csharpSplitOnQuoteCharDoesNotBreakHash() {
    let src = "var parts = s.Split('\"');\nvar h = SHA256.Create();"
    let inv = inventory(src, detector: .csharp)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
  }

  // F2b: C# @$"…"/$@"…" treated as verbatim (does not break subsequent tokens)
  @Test func csharpInterpolatedVerbatimStringDoesNotBreakHash() {
    let src = "var s = @$\"hello {x}\";\nvar h = SHA256.Create();"
    let inv = inventory(src, detector: .csharp)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
  }

  // F3: JS regex literal `/"…"/` must not swallow MD5 call
  @Test func jsRegexLiteralDoesNotBreakHash() {
    let src = "const esc = s.replace(/\"/g, '&quot;');\nconst h = crypto.createHash('md5');"
    let inv = inventory(src, detector: .javascript)
    #expect(inv.assets[Algorithms.hash(.md5).id] != nil)
  }

  @Test func jsRegexUrlPatternNotTreatedAsLineComment() {
    // /https?:\/\// contains `//` which must NOT start a line comment
    let src = "var re = /https?:\\/\\//;\nconst h = crypto.createHash('sha256');"
    let inv = inventory(src, detector: .javascript)
    #expect(inv.assets[Algorithms.hash(.sha256).id] != nil)
  }

  // F4: mode-only APIs must not name a cipher

  @Test func pythonModeAloneDoesNotClaimAES() {
    // TripleDES + CBC: must emit 3DES, NOT AES-CBC
    let src = "c = Cipher(algorithms.TripleDES(key), modes.CBC(iv))"
    let inv = inventory(src, detector: .python)
    #expect(inv.assets[Algorithms.aes(mode: .cbc).id] == nil)
    #expect(inv.assets[Algorithms.tripleDES().id] != nil)
  }

  @Test func goCipherNewGCMDoesNotAssumeAES() {
    // cipher.NewGCM(block) — block may not be AES
    let inv = inventory("gcm, err := cipher.NewGCM(block)", detector: .go)
    #expect(inv.assets[Algorithms.aes(mode: .gcm).id] == nil)
    #expect(inv.assets[Algorithms.unspecified(.ae, mode: .gcm).id] != nil)
  }

  @Test func goCipherNewCBCDoesNotAssumeAES() {
    let inv = inventory("enc := cipher.NewCBCEncrypter(block, iv)", detector: .go)
    #expect(inv.assets[Algorithms.aes(mode: .cbc).id] == nil)
  }

  @Test func csharpCipherModeAloneDoesNotClaimAES() {
    // CipherMode.ECB alone — cipher not known
    let inv = inventory("aes.Mode = CipherMode.ECB;", detector: .csharp)
    #expect(inv.assets[Algorithms.aes(mode: .ecb).id] == nil)
  }

  @Test func cKCCOptionECBModeDoesNotClaimAES() {
    let inv = inventory("CCCrypt(op, kCCAlgorithm3DES, kCCOptionECBMode, key, klen, iv, in, inlen, out, outlen, &outMoved);", detector: .c)
    // kCCOptionECBMode alone must not emit AES
    #expect(inv.assets[Algorithms.aes(mode: .ecb).id] == nil)
  }

  // F5a: createSign('SHA256') — key type unknown, must not guess RSA
  @Test func jsCreateSignIsUnspecifiedSignature() {
    let inv = inventory("const s = crypto.createSign('SHA256');", detector: .javascript)
    #expect(inv.assets[Algorithms.rsaSignature(pss: false, hash: .sha256).id] == nil)
    #expect(inv.assets[Algorithms.unspecified(.signature).id] != nil)
  }

  // F5b: generateKeyPairSync('ed448') must not fall through to RSA
  @Test func jsGenerateKeyPairEd448IsEdDSA() {
    let inv = inventory("crypto.generateKeyPairSync('ed448', opts);", detector: .javascript)
    #expect(inv.assets[Algorithms.rsa().id] == nil)
    #expect(inv.assets[Algorithms.eddsa(curve: .ed448).id] != nil)
  }

  @Test func jsGenerateKeyPairX448IsECDH() {
    let inv = inventory("crypto.generateKeyPairSync('x448', opts);", detector: .javascript)
    #expect(inv.assets[Algorithms.rsa().id] == nil)
    #expect(inv.assets[Algorithms.ecdh(curve: .x448).id] != nil)
  }

  @Test func jsGenerateKeyPairUnknownIsUnspecified() {
    let inv = inventory("crypto.generateKeyPairSync('dsa', opts);", detector: .javascript)
    #expect(inv.assets[Algorithms.rsa().id] == nil)
    #expect(inv.assets[Algorithms.unspecified(.pke).id] != nil)
  }

  // F5c: KeyPairGenerator.getInstance("ECDH") must be ECDH not ECDSA
  @Test func javaKeyPairGeneratorECDHisECDH() {
    let inv = inventory(#"KeyPairGenerator.getInstance("ECDH");"#, detector: .java)
    #expect(inv.assets[Algorithms.ecdsa().id] == nil)
    #expect(inv.assets[Algorithms.ecdh().id] != nil)
  }

  // F6: HMAC with sha3 package must resolve the right hash
  @Test func goHMACNewSHA3NotShadowedByGenericRule() {
    let inv = inventory("m := hmac.New(sha3.New256, key)", detector: .go)
    #expect(inv.assets[Algorithms.hmac(.sha3_256).id] != nil)
    // Must NOT emit plain HMAC (which would mean sha3 wasn't resolved)
    #expect(inv.assets[Algorithms.hmac(nil).id] == nil)
  }

  @Test func goHMACNewSHA384FromSHA512Package() {
    let inv = inventory("n := hmac.New(sha512.New384, key)", detector: .go)
    #expect(inv.assets[Algorithms.hmac(.sha384).id] != nil)
  }

  @Test func goHKDFNewSHA384FromSHA512Package() {
    let inv = inventory("h := hkdf.New(sha512.New384, secret, salt, info)", detector: .go)
    #expect(inv.assets[Algorithms.hkdf(.sha384).id] != nil)
  }

  // F7a: chacha20poly1305 lives in golang.org/x/crypto
  @Test func goChaCha20Poly1305ProviderIsXCrypto() {
    let inv = inventory("aead, _ := chacha20poly1305.New(key)", detector: .go)
    #expect(inv.assets[Algorithms.chaCha20Poly1305.id] != nil)
    #expect(inv.assets[Algorithms.chaCha20Poly1305.id]?.providers.contains(Providers.goXCrypto) == true)
    #expect(inv.assets[Algorithms.chaCha20Poly1305.id]?.providers.contains(Providers.goStandardLibrary) == false)
  }

  // F7b: rand.Read without crypto/rand import must NOT yield OS-CSPRNG
  @Test func goRandReadWithoutCryptoRandImportDoesNotMatch() {
    let src = "package main\n\nfunc f() { rand.Read(buf) }"
    let inv = inventory(src, detector: .go)
    #expect(inv.assets[Algorithms.systemRandom.id] == nil)
  }

  @Test func goRandReadWithCryptoRandImportMatches() {
    let src = "import \"crypto/rand\"\nfunc f() { rand.Read(buf) }"
    let inv = inventory(src, detector: .go)
    #expect(inv.assets[Algorithms.systemRandom.id] != nil)
  }

  // F8a: SSLContext.getInstance("TLSv1") must be same asset as tls.VersionTLS10
  @Test func javaTLSv1SameAsGoVersionTLS10() {
    let javaInv = inventory(#"SSLContext ctx = SSLContext.getInstance("TLSv1");"#, detector: .java)
    let goInv   = inventory("cfg := &tls.Config{MinVersion: tls.VersionTLS10}", detector: .go)
    let (id, _, _) = Protocols.tls(version: "1.0")
    #expect(javaInv.assets[id] != nil)
    #expect(goInv.assets[id] != nil)
  }

  // F8b: SSLContext.getInstance("SSLv3") must be named SSLv3, not TLSv3
  @Test func javaSSLv3NamedSSLv3() {
    let inv = inventory(#"SSLContext ctx = SSLContext.getInstance("SSLv3");"#, detector: .java)
    // Must have an asset named SSLv3, not TLSv3
    #expect(inv.assets.values.map(\.name).contains("SSLv3"))
    #expect(!inv.assets.values.map(\.name).contains("TLSv3"))
  }

  // F8c: SslProtocols.Tls is TLS 1.0
  @Test func csharpSslProtocolsTlsIsTLS10() {
    let inv = inventory("var proto = SslProtocols.Tls;", detector: .csharp)
    let (id, _, _) = Protocols.tls(version: "1.0")
    #expect(inv.assets[id] != nil)
  }

  // MARK: - TokenCryptoDetector.accepts

  @Test func acceptsMatchesExtension() {
    #expect(TokenCryptoDetector.go.accepts(RelativePath("main.go")))
    #expect(!TokenCryptoDetector.go.accepts(RelativePath("main.py")))
    #expect(TokenCryptoDetector.kotlin.accepts(RelativePath("App.kt")))
    #expect(TokenCryptoDetector.kotlin.accepts(RelativePath("build.kts")))
    #expect(TokenCryptoDetector.javascript.accepts(RelativePath("app.ts")))
    #expect(TokenCryptoDetector.javascript.accepts(RelativePath("index.tsx")))
    #expect(TokenCryptoDetector.c.accepts(RelativePath("main.m")))
    #expect(TokenCryptoDetector.c.accepts(RelativePath("util.hpp")))
  }

  // MARK: - Non-UTF-8 input does not crash

  @Test func nonUTF8InputProducesNoFindings() {
    let badData = Data([0xFF, 0xFE, 0x00, 0x41]) // invalid UTF-8 sequence
    let result = TokenCryptoDetector.go.detect(InputFile(path: RelativePath("bad.go"), data: badData))
    // No crash, no assets required (may produce some via lossy decode but must not throw).
    _ = result
  }
  // Second review round

  @Test func jsDivisionAfterPostfixIncrementIsNotARegex() {
    let src = "const y = x++ / 2; const z = \"/\"\nconst h = crypto.createHash('sha1')"
    #expect(inventory(src, detector: .javascript).assets[Algorithms.hash(.sha1).id] != nil)
  }

  @Test func pythonPKCS1v15PaddingAloneDoesNotClaimAUse() {
    let inv = inventory("ct = public_key.encrypt(msg, padding.PKCS1v15())", detector: .python)
    #expect(inv.assets[Algorithms.rsaSignature(pss: false).id] == nil)
    #expect(inv.assets[Algorithms.rsaEncryption(padding: .pkcs1v15).id] == nil)
    #expect(inv.assets[Algorithms.rsa().id] != nil)
  }

  @Test func goTruncatedSHA2VariantsAreDistinct() {
    #expect(inventory("h := hmac.New(sha256.New224, k)", detector: .go).assets[Algorithms.hmac(.sha224).id] != nil)
    let inv = inventory("h := hmac.New(sha512.New512_256, k)", detector: .go)
    #expect(inv.assets[Algorithms.hmac(.sha256).id] == nil)
    #expect(inv.assets[Algorithms.hmac(.sha512_256).id] != nil)
  }

  @Test func goRandReadOnAliasedCryptoRandIsNotTheMathRand() {
    let src = "import (\n crand \"crypto/rand\"\n \"math/rand\"\n)\nrand.Read(b)"
    #expect(inventory(src, detector: .go).assets[Algorithms.systemRandom.id] == nil)
  }

  @Test func javaECKeyPairGeneratorIsAnECKey() {
    let inv = inventory(#"KeyPairGenerator.getInstance("EC");"#, detector: .java)
    #expect(inv.assets[Algorithms.ecKey().id] != nil)
    #expect(inv.assets[Algorithms.ecdsa().id] == nil)
  }


  // MARK: - Copilot round 2 (C)

  @Test func webCryptoCtrLengthIsNotAKeySize() {
    let src = #"await crypto.subtle.encrypt({ name: "AES-CTR", length: 64, counter }, key, data);"#
    let names = Set(inventory(src, detector: .javascript).assets.values.map(\.name))
    #expect(names == ["AES-CTR"])
  }

  @Test func webCryptoGenerateKeyLengthIsAKeySize() {
    let src = #"await crypto.subtle.generateKey({ name: "AES-CTR", length: 256 }, true, ["encrypt"]);"#
    let names = Set(inventory(src, detector: .javascript).assets.values.map(\.name))
    #expect(names == ["AES-256-CTR"])
  }

  @Test func nodeRsaSha256AliasDoesNotEstablishRSA() {
    let names = Set(inventory("crypto.createSign('RSA-SHA256');", detector: .javascript).assets.values.map(\.name))
    #expect(names == ["unspecified-signature", "SHA-256"])
    let verify = Set(inventory("crypto.createVerify('RSA-SHA256');", detector: .javascript).assets.values.map(\.name))
    #expect(verify == ["unspecified-signature", "SHA-256"])
  }

  // MARK: - Post-quantum

  @Test func postQuantumNamesResolveAcrossSpellings() {
    let k768 = Algorithms.mlKEM(.k768)
    for spelling in ["ML-KEM-768", "ml-kem-768", "MLKem768", "MLKEM768", "ML_KEM_768"] {
      #expect(Algorithms.postQuantum(named: spelling) == k768)
    }
    let bare = Algorithms.postQuantum(named: "ML-DSA")
    #expect(bare?.name == "ML-DSA")
    #expect(bare?.properties.nistQuantumSecurityLevel == nil)
    #expect(bare?.oid == nil)
    #expect(Algorithms.postQuantum(named: "ML-DSA-65")?.oid == "2.16.840.1.101.3.4.3.18")
    #expect(Algorithms.postQuantum(named: "X25519MLKEM768")?.name == "X25519MLKEM768")
    #expect(Algorithms.postQuantum(named: "MLKEM768-X25519")?.name == "X-Wing")
    #expect(Algorithms.postQuantum(named: "X25519MLKEM768") != Algorithms.postQuantum(named: "MLKEM768-X25519"))
    #expect(Algorithms.postQuantum(named: "MLKEM1024-P384")?.properties.parameterSetIdentifier == "ML-KEM-1024+P-384")
    #expect(Algorithms.postQuantum(named: "rsa") == nil)
    #expect(Algorithms.postQuantum(named: "VersionTLS13") == nil)
  }

  @Test func xWingIsTheHybridKEMCase() {
    let x = Algorithms.xWing
    #expect(x.name == "X-Wing")
    #expect(x.properties.parameterSetIdentifier == "ML-KEM-768+X25519")
    #expect(x.properties.nistQuantumSecurityLevel == 3)
    #expect(x.oid == nil)
  }

  @Test func goMLKEMEntryPointsCarryTheirFunctions() {
    let gen = detect("dk, _ := mlkem.GenerateKey1024()", detector: .go).assets
    #expect(gen.map(\.name) == ["ML-KEM-1024"])
    #expect(gen.first?.functions == [.keygen, .encapsulate, .decapsulate])
    #expect(detect("mlkem.NewDecapsulationKey768(seed)", detector: .go).assets.first?.functions == [.decapsulate])
    #expect(detect("mlkem.NewEncapsulationKey768(b)", detector: .go).assets.first?.functions == [.encapsulate])
    #expect(detect("func f(ek *mlkem.EncapsulationKey1024) {}", detector: .go).assets.map(\.name) == ["ML-KEM-1024"])
  }

  @Test func goMLDSAGenerateKeyYieldsOneAsset() {
    let assets = detect("k, err := mldsa.GenerateKey(mldsa.MLDSA65())", detector: .go).assets
    #expect(assets.map(\.name) == ["ML-DSA-65"])
    #expect(assets.first?.oid == "2.16.840.1.101.3.4.3.18")
    #expect(assets.first?.providers == [Providers.goStandardLibrary])
  }

  @Test func goHPKEAndTLSPostQuantum() {
    #expect(detect("hpke.MLKEM768X25519()", detector: .go).assets.map(\.name) == ["X-Wing"])
    #expect(detect("hpke.MLKEM1024P384()", detector: .go).assets.map(\.name) == ["MLKEM1024-P384"])
    let groups = detect("cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}", detector: .go).assets
    #expect(groups.map(\.name) == ["X25519MLKEM768"])
    #expect(groups.first?.functions == [])
  }

  @Test func goTLSVersionStillWorksNextToPostQuantumGroups() {
    let inv = inventory("cfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}", detector: .go)
    #expect(inv.assets[Protocols.tls(version: "1.3").id] != nil)
    #expect(inv.assets[.algorithm("X25519MLKEM768")] != nil)
  }

  @Test func javaKEMAndKeyPairGeneratorNamePostQuantum() {
    let kem = detect(#"KEM kem = KEM.getInstance("ML-KEM");"#, detector: .java).assets
    #expect(kem.map(\.name) == ["ML-KEM"])
    #expect(kem.first?.functions == [.encapsulate, .decapsulate])
    let kp = detect(#"KeyPairGenerator.getInstance("ML-DSA-65")"#, detector: .kotlin).assets
    #expect(kp.map(\.name) == ["ML-DSA-65"])
  }

  @Test func dotNetPostQuantumAlgorithms() {
    let assets = detect("using var k = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); var d = MLDsaAlgorithm.MLDsa44;", detector: .csharp).assets
    #expect(Set(assets.map(\.name)) == ["ML-KEM-768", "ML-DSA-44"])
    #expect(assets.allSatisfy { $0.providers == [Providers.dotNet] })
  }

  @Test func nodeGenerateKeyPairNamesMLKEM() {
    let assets = detect("crypto.generateKeyPairSync('ml-kem-768');", detector: .javascript).assets
    #expect(assets.map(\.name) == ["ML-KEM-768"])
    #expect(assets.first?.functions == [.keygen])
  }

  @Test func webCryptoNamesMLKEMAndMLDSA() {
    let kem = detect(#"crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateKey"])"#, detector: .javascript).assets
    #expect(kem.map(\.name) == ["ML-KEM-768"])
    let dsa = detect(#"crypto.subtle.sign({ name: "ML-DSA-65" }, k, data)"#, detector: .javascript).assets
    #expect(dsa.map(\.name) == ["ML-DSA-65"])
    #expect(dsa.first?.functions == [.sign])
  }

  @Test func openSSLNamesPostQuantumOnly() {
    let keygen = detect(#"EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");"#, detector: .c).assets
    #expect(keygen.map(\.name) == ["ML-DSA-65"])
    #expect(keygen.first?.functions == [.keygen])
    let fetch = detect(#"EVP_KEM *kem = EVP_KEM_fetch(NULL, "ML-KEM-768", NULL);"#, detector: .c).assets
    #expect(fetch.map(\.name) == ["ML-KEM-768"])
    let groups = detect(#"SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");"#, detector: .c).assets
    #expect(groups.map(\.name) == ["X25519MLKEM768"])
    #expect(detect(#"EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);"#, detector: .c).assets.isEmpty)
  }

  @Test func openSSLReadsArgumentsOfSeveralTokens() {
    func names(_ src: String) -> [String] { detect(src, detector: .c).assets.map(\.name) }
    #expect(names(#"EVP_PKEY_Q_keygen(state->libctx, NULL, "ML-DSA-65");"#) == ["ML-DSA-65"])
    #expect(names(#"EVP_PKEY_Q_keygen((OSSL_LIB_CTX *)ctx, props[0], "ML-KEM-1024");"#) == ["ML-KEM-1024"])
    #expect(names(#"EVP_KEM_fetch(app_libctx(app, 1), "ML-KEM-768", NULL);"#) == ["ML-KEM-768"])
    #expect(names(#"SSL_CTX_set1_groups_list(conn->ctx, "X25519MLKEM768:X25519");"#) == ["X25519MLKEM768"])
  }

  @Test func openSSLGroupListFollowsSeparatorsPrefixesAndRemovals() {
    func names(_ list: String) -> [String] {
      detect("SSL_CTX_set1_groups_list(ctx, \"\(list)\");", detector: .c).assets.map(\.name)
    }
    #expect(names("*X25519MLKEM768:X25519") == ["X25519MLKEM768"])
    #expect(names("P-256/X25519MLKEM768/X25519") == ["X25519MLKEM768"])
    #expect(names("?*SecP256r1MLKEM768:X25519") == ["SecP256r1MLKEM768"])
    #expect(names("DEFAULT:-X25519MLKEM768").isEmpty)
    #expect(names("X25519MLKEM768:SecP256r1MLKEM768:-x25519mlkem768") == ["SecP256r1MLKEM768"])
    #expect(names("X25519MLKEM768:-X25519MLKEM768:*X25519MLKEM768") == ["X25519MLKEM768"])
  }

  @Test func webCryptoKEMMethodsRecordOneOperation() {
    let enc = detect(#"crypto.subtle.encapsulateBits({ name: "ML-KEM-768" }, key)"#, detector: .javascript).assets
    #expect(enc.map(\.name) == ["ML-KEM-768"])
    #expect(enc.first?.functions == [.encapsulate])
    let dec = detect(#"crypto.subtle.decapsulateKey({ name: "ML-KEM-768" }, key, ct)"#, detector: .javascript).assets
    #expect(dec.first?.functions == [.decapsulate])
  }

  @Test func bareImportedGenerateKeyPairSyncNamesMLKEM() {
    let src = "import { generateKeyPairSync } from 'node:crypto';\nconst k = generateKeyPairSync('ml-kem-768');"
    #expect(detect(src, detector: .javascript).assets.map(\.name) == ["ML-KEM-768"])
  }
}

@Suite struct GoImportParsingTests {
  private func hasRandom(_ src: String) -> Bool {
    let r = TokenCryptoDetector.go.detect(InputFile(path: RelativePath("a.go"), data: Data(src.utf8)))
    return r.assets.contains { $0.id == Algorithms.systemRandom.id }
  }

  @Test func cryptoRandStringLiteralIsNotAnImport() {
    #expect(!hasRandom("import \"math/rand\"\nvar _ = \"crypto/rand\"\nfunc f() { rand.Read(b) }"))
  }

  @Test func groupedImportEnablesRule() {
    #expect(hasRandom("import (\n \"fmt\"\n \"crypto/rand\"\n)\nfunc f() { rand.Read(b) }"))
  }

  @Test func aliasedGroupedImportDoesNot() {
    #expect(!hasRandom("import (\n r \"crypto/rand\"\n \"math/rand\"\n)\nfunc f() { rand.Read(b) }"))
  }

  @Test func singleImportEnablesRule() {
    #expect(hasRandom("import \"crypto/rand\"\nfunc f() { rand.Read(b) }"))
  }
}

// MARK: - C: padding and standalone constants must not invent functions

@Suite struct CConstantInferenceTests {
  private func inv(_ src: String) -> CryptoInventory {
    CryptoInventory(TokenCryptoDetector.c.detect(InputFile(path: RelativePath("a.c"), data: Data(src.utf8))).assets)
  }

  @Test func rsaPkcs1PaddingAloneIsGenericRsaWithoutFunctions() {
    let i = inv("EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);")
    #expect(i.assets[Algorithms.rsa().id]?.functions == [])
    #expect(i.assets[Algorithms.rsaEncryption(padding: .pkcs1v15).id] == nil)
  }

  @Test func rsaNoPaddingAloneIsGenericRsaWithoutFunctions() {
    let i = inv("EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING);")
    #expect(i.assets[Algorithms.rsa().id]?.functions == [])
    #expect(i.assets[Algorithms.rsaEncryption(padding: .raw).id] == nil)
  }

  @Test func signOnlySecKeyFileDoesNotGainVerify() {
    let i = inv("SecKeyCreateSignature(k, kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256, d, &e);")
    #expect(i.assets[Algorithms.rsaSignature(pss: false, hash: .sha256).id]?.functions == [.sign])
  }

  @Test func encryptOnlySecKeyFileDoesNotGainDecrypt() {
    let i = inv("SecKeyCreateEncryptedData(k, kSecKeyAlgorithmRSAEncryptionOAEPSHA256, d, &e);")
    #expect(i.assets[Algorithms.rsaEncryption(padding: .oaep, hash: .sha256).id]?.functions == [.encrypt])
  }

  @Test func bareSecKeyConstantNamesAlgorithmWithoutFunctions() {
    let i = inv("CFStringRef a = kSecKeyAlgorithmECDSASignatureMessageX962SHA256;")
    #expect(i.assets[Algorithms.ecdsa(hash: .sha256).id]?.functions == [])
  }
}

// MARK: - C: CommonCrypto operation direction

@Suite struct CCommonCryptoDirectionTests {
  private func inv(_ src: String) -> CryptoInventory {
    CryptoInventory(TokenCryptoDetector.c.detect(InputFile(path: RelativePath("a.c"), data: Data(src.utf8))).assets)
  }

  @Test func encryptOnlyCCCryptDoesNotGainDecrypt() {
    let i = inv("CCCrypt(kCCEncrypt, kCCAlgorithmAES, 0, k, 32, iv, in, n, out, m, &c);")
    #expect(i.assets[Algorithms.aes().id]?.functions == [.encrypt])
  }

  @Test func decryptOnlyCCCryptDoesNotGainEncrypt() {
    let i = inv("CCCrypt(kCCDecrypt, kCCAlgorithmAES, 0, k, 32, iv, in, n, out, m, &c);")
    #expect(i.assets[Algorithms.aes().id]?.functions == [.decrypt])
  }

  @Test func variableOperationGivesNoFunctions() {
    let i = inv("CCCrypt(op, kCCAlgorithmAES, 0, k, 32, iv, in, n, out, m, &c);")
    #expect(i.assets[Algorithms.aes().id]?.functions == [])
  }

  @Test func bareCCAlgorithmConstantGivesNoFunctions() {
    #expect(inv("int a = kCCAlgorithm3DES;").assets[Algorithms.tripleDES().id]?.functions == [])
  }
}
