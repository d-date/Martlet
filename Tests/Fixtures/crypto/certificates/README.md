# Test certificate fixtures

**Throwaway keys for testing only. Never use in production.**

## Generation commands

```sh
# RSA-2048 self-signed certificate (SHA-256 signature)
openssl genrsa -out rsa2048.key.pem 2048
openssl req -new -x509 -key rsa2048.key.pem -out rsa2048.cert.pem -days 3650 \
  -subj "/CN=Test RSA/O=Martlet Tests/C=JP"

# EC P-256 self-signed certificate (ecdsa-with-SHA256)
openssl ecparam -name prime256v1 -genkey -noout -out ec-p256.key.pem
openssl req -new -x509 -key ec-p256.key.pem -out ec-p256.cert.pem -days 3650 \
  -subj "/CN=Test EC/O=Martlet Tests/C=JP"

# Ed25519 self-signed certificate
openssl genpkey -algorithm ed25519 -out ed25519.key.pem
openssl req -new -x509 -key ed25519.key.pem -out ed25519.cert.pem -days 3650 \
  -subj "/CN=Test Ed25519/O=Martlet Tests/C=JP"

# ML-DSA-65 self-signed certificate (OpenSSL 3.5; the private key was not kept)
openssl req -x509 -newkey ML-DSA-65 -nodes -keyout /dev/null -out mldsa65.cert.pem -days 3650 \
  -subj "/CN=Test ML-DSA-65/O=Martlet Tests/C=JP"

# ML-KEM-768 public key (OpenSSL 3.5; the private key was not kept)
openssl genpkey -algorithm ML-KEM-768 | openssl pkey -pubout -out mlkem768.pub

# DER-encoded certificate (same content as rsa2048.cert.pem)
openssl x509 -in rsa2048.cert.pem -out rsa2048.cert.der -outform DER

# PEM bundle: two certificates in one file (rsa2048 + ec-p256)
cat rsa2048.cert.pem ec-p256.cert.pem > bundle.pem

# Private keys (PKCS#1, encrypted PKCS#8, PKCS#12) are not committed. CertificateDetectorTests
# synthesizes them in memory, since the detector reads only their labels and the RSA modulus.

# RSA public key in SPKI/SubjectPublicKeyInfo format
openssl rsa -in rsa2048.key.pem -pubout -out rsa-public.pub

# Garbage PEM (invalid base64 inside a CERTIFICATE block)
printf '-----BEGIN CERTIFICATE-----\nthisisnotvalidbase64!!!\n-----END CERTIFICATE-----\n' > garbage.pem

# RSA-PSS (SHA-256, salt 32) self-signed certificate, DER; the JP CSCA 2013/2015 certificates are PSS
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out pss.key
openssl req -new -x509 -key pss.key -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 \
  -days 3650 -subj "/CN=Test RSA-PSS/O=Martlet Tests/C=JP" -outform DER -out rsa-pss.cert.der

# EC P-384 key with explicit curve parameters (as ICAO CSCAs use), DER
openssl ecparam -name secp384r1 -param_enc explicit -genkey -noout -out ec384.key
openssl req -new -x509 -key ec384.key -sha384 -days 3650 \
  -subj "/CN=Test EC explicit P-384/O=Martlet Tests/C=JP" -outform DER -out ec-p384-explicit.cert.der
```

The keys of these two were not kept.

`ec-p256.spki.der` is the public key of `ec-p256.cert.pem` as bare DER:

```sh
openssl x509 -in ec-p256.cert.pem -pubkey -noout | openssl pkey -pubin -outform DER -out ec-p256.spki.der
```

`empty.crl` is a DER CRL with no entries, issued by a throwaway P-256 key with `openssl ca -gencrl`
and converted with `openssl crl -outform DER`. Its key was not kept.

## Expected fingerprints (SHA-256 of DER bytes)

- `rsa2048.cert.pem` / `rsa2048.cert.der`: `b6cc0c5c9e2b14a37efb27687b41ddffb5ac1ec5fa49107df10f6b7a2b7db3de`
- `ec-p256.cert.pem`: `b00553e85f275481959b5950fe05ba2f91e597616512e8e35ca8b71f0e6fed89`
- `ed25519.cert.pem`: `e0f8a94b7bae228d66d297352b26bd4126f2f01aaf2d9a77aeaeebd9ddd719d3`

## Expected SPKI fingerprints (SHA-256 of SubjectPublicKeyInfo DER)

- RSA-2048 public key: `08eeda88abb2a696177900f2b6c146928b31919634e53341ea593ea536e58e94`
- EC P-256 public key: `21e87a9a72184dd65b1984c6cb004ac60bc8358137954a1003fabc20a7403f7e`
- Ed25519 public key: `3ffa2a6d6672cc86442a224db1015871a13339cffeccac54beccacc47f752a5a`

`ec-bp512r1-explicit.pub` is a brainpoolP512r1 public key with explicit curve parameters. Its private
key was not kept:

```sh
openssl ecparam -name brainpoolP512r1 -genkey -noout -param_enc explicit -out k.pem
openssl ec -in k.pem -param_enc explicit -pubout -out ec-bp512r1-explicit.pub
```

`ec-p256-prime-other-b.pub` is a P-256 public key with explicit curve parameters, made the same way with
`-name prime256v1`, whose curve coefficient b has its last byte changed from `4b` to `4a`. It uses the
P-256 prime but is not P-256.
