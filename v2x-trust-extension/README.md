# v2x-trust-extension

Checks for messages that other vehicles and roadside units send by radio (V2X), before
the content reaches a function of the vehicle.

The peer table of zonal-zero-trust-auth holds the keys of ECUs that are known when the
vehicle is built. The sender of a V2X message is a stranger, so its key has to be proven by
a certificate chain that ends at a trusted root.

## Checks

| Step | Class | Refused with |
|---|---|---|
| Length of the frame | `V2xNetworkAdapter` | `kInvalidInput` |
| Certificate of the intermediate authority, signed by the root | `V2xTrustVerifier` | `kRootSignatureInvalid`, `kIntermediateExpired` |
| Pseudonym certificate of the sender, signed by the intermediate authority | `V2xTrustVerifier` | `kLeafSignatureInvalid`, `kLeafExpired` |
| Signature of the message | `V2xTrustVerifier` | `kBsmSignatureInvalid` |
| Age of the message | `V2xNetworkAdapter` | `kMessageStale`, `kMessageInFuture` |
| Ranges of position, speed and heading | `V2xNetworkAdapter` | `kContentOutOfRange` |

A fault of the crypto provider is reported as `kCryptoError`, so that a broken accelerator
is not mistaken for an attack. Every other result than `kTrusted` leaves the event of the
caller unchanged. A receiver without a valid time (clock value 0) refuses every message.

## Result

`Deserialise()` creates an event with a `CooperativeAwarenessAdvisory`: position, speed,
heading, time and a short hash that links the messages of one pseudonym.

An advisory is not a `SensorFaultEvent` and does not go to
`SafetyArbitrator::IngestFault()`. A message of another vehicle that fails its check does
not reduce the perception of the own vehicle. The signature also does not show that the
values in the message are true: the consumer treats them as an unconfirmed input and
compares them with its own sensors.

## Limits

- Frame layout and certificate are the simplified ones of this repository, which differ from the
  encoding of IEEE 1609.2. A certificate holds a key, a validity period and a signature.
- Revocation lists, application permissions (PSID), regions and the change of the root key
  belong to the V2X stack of the vehicle.
- `V2xFreshnessLimits` have no default. The time of a message has a resolution of one
  second; within the accepted age a copy is accepted like the original.
- `Receive()` and `Transmit()` belong to the radio of the integration and return an error here.
- `Serialise()` packs an advisory for the distribution inside the vehicle, without a
  signature.
- The hash of the pseudonym allows a vehicle to be followed as long as it keeps its
  pseudonym. Do not store it.
