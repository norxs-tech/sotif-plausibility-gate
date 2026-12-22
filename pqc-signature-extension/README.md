# pqc-signature-extension

`HybridAuthGate` adds an ML-DSA-65 signature (NIST FIPS 204) to the handshake of
zonal-zero-trust-auth. A node is authenticated only if its ECDSA-P256 signature and its
ML-DSA-65 signature over the same challenge are both valid. An attacker who can break one
of the two algorithms still cannot authenticate.

## Sequence

```
Zonal gateway                                             Zone node
  engine.ProcessAuthRequest(request)      ◄────────────── request
  engine.GetPendingChallenge()            ──────────────► challenge
                                          ◄────────────── response with the ECDSA signature
                                                          and the ML-DSA-65 signature
  gate.ProcessAuthResponse(engine, response, pqc_signature, token)
     1. state of the engine: a challenge must be pending
     2. ML-DSA-65 signature with the key from the table of the gate
     3. engine.ProcessAuthResponse(): ECDSA signature, session key, state
```

The second signature is checked first, and the engine is called only if it is valid. There
is no moment in which a session exists with one valid signature only. The gate takes the
challenge from the engine and the key from its own table; the caller supplies neither.

## Results

| Result | Meaning |
|---|---|
| `kOk` | Both signatures are valid, the token is written |
| `kInvalidState` | No challenge is pending; the engine is left as it is |
| `kSignatureInvalid` | One signature is invalid, or the node has no entry in the table |
| `kCryptoError` | The provider reports a fault, or there is no ML-DSA implementation |

After a failed verification the engine is in `kRevoked` and is released with `Reset()`, as
in zonal-zero-trust-auth.

## Content

- `PqcSignaturePlatformInterface`: verification with fixed sizes (public key 1,952 bytes,
  signature 3,309 bytes).
- `UnavailablePqcSignatureProvider`: returns `kNotSupported`. A build with it
  authenticates nobody.
- `HybridAuthGate` and `PqcPeerEntry`, the table with the ML-DSA-65 keys of the nodes.

The repository contains **no implementation of ML-DSA**. An integration connects one, for
example the ML-DSA of OpenSSL 3.5 or later, or the library of the controller supplier.
The signature does not fit into one Ethernet frame; the transport of the response needs
SOME/IP-TP or an equivalent.
