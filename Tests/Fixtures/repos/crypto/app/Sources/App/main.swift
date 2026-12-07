// Uses Crypto for AES-GCM encryption and X509 for certificate parsing.
#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import _CryptoExtras
import X509

let key = SymmetricKey(size: .bits256)
let sealed = try AES.GCM.seal(Data(), using: key)
let digest = SHA256.hash(data: Data())
let legacy = Insecure.MD5.hash(data: Data())
let mac = HMAC<SHA256>.authenticationCode(for: Data(), using: key)
let signing = P256.Signing.PrivateKey()
let enclave = try SecureEnclave.P256.Signing.PrivateKey()
let rsa = try _RSA.Signing.PrivateKey(keySize: .bits2048)
let pss = try rsa.signature(for: Data(), padding: .PSS)
// AES.GCM.open in a comment is not a use.
