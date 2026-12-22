# pqc-kem-extension

`PqcKemPlatformInterface` is the platform interface for the key encapsulation mechanism
ML-KEM-768 (NIST FIPS 203). It is the companion of `CryptoPlatformInterface` in
zonal-zero-trust-auth, which has functions for random numbers, SHA-256, ECDSA and HKDF and
none for a key encapsulation.

## Purpose

zonal-zero-trust-auth derives a session key from the master secret and the public
challenge. Whoever obtains the master secret later can decrypt recorded traffic. The
remedy is an ephemeral key exchange, and a KEM is the half of it that withstands a quantum
computer. The intended use is hybrid: the shared secret of the KEM and that of a classical
exchange both enter the key derivation, so that breaking one of them is not enough.

The exchange itself changes the handshake and is not part of this repository.

## Content

| Item | Size (FIPS 203, ML-KEM-768) |
|---|---|
| Encapsulation key | 1,184 bytes |
| Decapsulation key | 2,400 bytes |
| Ciphertext | 1,088 bytes |
| Shared secret | 32 bytes |

- `PqcKemPlatformInterface`: key generation, encapsulation, decapsulation with fixed
  buffers.
- `UnavailablePqcKemProvider`: returns `kNotSupported` for every call. It is the provider
  for builds without ML-KEM.

The repository contains **no implementation of ML-KEM**. An integration connects one, for
example the ML-KEM of OpenSSL 3.5 or later on the application cores, or the library of the
controller supplier for a hardware security engine.

## Notes for an implementation

- Decapsulation of a damaged ciphertext succeeds and gives a random-looking secret
  (implicit rejection in FIPS 203). The two sides notice it only when the first
  authenticated message fails.
- The outputs are valid only if the result is `kOk`.
- Overwrite the decapsulation key and the shared secret after use.
- An ML-KEM-768 exchange adds 1,184 and 1,088 bytes to the handshake. Classic CAN and a
  single SOME/IP frame over UDP need a transport protocol for that.
