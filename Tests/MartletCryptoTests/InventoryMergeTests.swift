import MartletCrypto
import MartletModel
import Testing

@Suite struct InventoryMergeTests {
  @Test func equalIDsFoldTogetherWhateverTheOrder() {
    let spec = Algorithms.aes(bits: 256, mode: .gcm)
    let a = spec.asset([.encrypt], at: CryptoOccurrence(path: RelativePath("a.swift"), line: 1), provider: Providers.cryptoKit)
    let b = spec.asset([.decrypt], at: CryptoOccurrence(path: RelativePath("b.go"), line: 2), provider: Providers.goStandardLibrary)
    let forward = CryptoInventory([a, b])
    let backward = CryptoInventory([b, a])
    #expect(forward == backward)
    let merged = forward.assets[.algorithm("AES-256-GCM")]
    #expect(merged?.functions == [.encrypt, .decrypt])
    #expect(merged?.occurrences.count == 2)
    #expect(merged?.providers == [Providers.cryptoKit, Providers.goStandardLibrary])
  }

  @Test func namesLeaveOutWhatTheCodeDoesNotShow() {
    #expect(Algorithms.aes(mode: .gcm).name == "AES-GCM")
    #expect(Algorithms.hmac(.sha256).name == "HMAC-SHA256")
    #expect(Algorithms.ecdsa(curve: .p256, hash: .sha256).name == "ECDSA-P256-SHA256")
    #expect(Algorithms.ecdh(curve: .x25519).name == "X25519")
    #expect(Algorithms.rsaEncryption(padding: .oaep, hash: .sha256).name == "RSAES-OAEP-SHA256")
  }

  @Test func paddingIsPartOfABlockCipherModeIdentity() {
    #expect(Algorithms.aes(mode: .cbc, padding: .pkcs5).name == "AES-CBC-PKCS5")
    #expect(Algorithms.aes(mode: .cbc, padding: .raw).name == "AES-CBC-NoPadding")
    #expect(Algorithms.aes(mode: .cbc).name == "AES-CBC")
    #expect(Algorithms.tripleDES(mode: .cbc, padding: .pkcs7).name == "3DES-CBC-PKCS7")
  }

  @Test func modesWithoutPaddingDropIt() {
    let gcm = Algorithms.aes(mode: .gcm, padding: .raw)
    #expect(gcm == Algorithms.aes(mode: .gcm))
    #expect(Algorithms.aes(bits: 128, mode: .ctr, padding: .pkcs5).name == "AES-128-CTR")
  }
}
