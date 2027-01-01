# ``CWT``

Read, build and check CBOR Web Tokens (RFC 8392) on top of COSE.

## Overview

```swift
import CWT
import Crypto
import Foundation

let key = P256.Signing.PrivateKey()

var claims = CWTClaims()
claims.issuer = "coap://as.example.com"
claims.expirationTime = CWTNumericDate(Date(timeIntervalSinceNow: 3600))
try claims.set(true, for: "custom")                    // unregistered claims by int or text label

let token = try CWT.signed(.claims(claims), using: key)
let bytes = token.encoded(cwtTagged: true)              // tag 61 around tag 18

let received = try CWT(decoding: bytes)                 // tag 61 and the COSE tag are optional
let verified = try received.validatedClaims(using: .signature(key.publicKey), at: Date(), leeway: 30)
```

``CWTClaims`` types iss, sub, aud, exp, nbf, iat and cti, checks their types when read, and keeps every other claim.

``CWT/CWT`` wraps a COSE_Sign1, COSE_Sign, COSE_Mac0, COSE_Mac, COSE_Encrypt0 or COSE_Encrypt message. An untagged message needs its ``CWT/CWT/Kind``.

``CWT/CWT/verifiedContent(using:options:)`` runs the COSE check and returns the Claims Set or, for a nested CWT, the inner token to check with its own key. ``CWT/CWT/validatedClaims(using:options:at:leeway:)`` also checks `exp` and `nbf`, and ``CWT/CWT/validatedClaims(using:options:at:leeway:issuer:audience:)`` then requires the `iss` and `aud` the caller expects, compared byte for byte.

``CWT/CWT/encrypted(_:algorithm:protected:unprotected:externalAAD:nonce:using:)`` builds a COSE_Encrypt0, and ``CWT/CWT/encrypted(_:algorithm:protected:unprotected:recipientKeyID:externalAAD:nonce:using:)`` a COSE_Encrypt with one direct recipient. ``CWT/CWT/Verifier/decryption(_:)`` checks either with the content key, and ``CWT/CWT/Verifier/layers(_:)`` checks a nested CWT with one verifier for each layer, such as `.layers([.decryption(key), .signature(publicKey)])` for a CWT signed and then encrypted.

## Topics

### Tokens

- ``CWT/CWT``
- ``CWT/CWT/Kind``
- ``CWTContent``

### Building

- ``CWT/CWT/signed(_:protected:unprotected:externalAAD:detach:using:)``
- ``CWT/CWT/authenticated(_:algorithm:protected:unprotected:externalAAD:detach:using:)``
- ``CWT/CWT/encrypted(_:algorithm:protected:unprotected:externalAAD:nonce:using:)``
- ``CWT/CWT/encrypted(_:algorithm:protected:unprotected:recipientKeyID:externalAAD:nonce:using:)``

### Claims

- ``CWTClaims``
- ``CWTNumericDate``

### Verification

- ``CWT/CWT/Verifier``
- ``CWT/CWT/VerificationOptions``
- ``CWT/CWT/verifiedContent(using:options:)``
- ``CWT/CWT/validatedClaims(using:options:at:leeway:)``
- ``CWT/CWT/validatedClaims(using:options:at:leeway:issuer:audience:)``
- ``CWTClaims/validateIssuer(_:)``
- ``CWTClaims/validateAudience(_:)``

### Errors

- ``CWTError``
