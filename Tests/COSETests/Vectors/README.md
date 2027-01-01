# Test vectors

JSON files copied unchanged from [cose-wg/Examples](https://github.com/cose-wg/Examples) at commit `53c9d634333bb4f529d78f5980fffa2667ee2c12`, folders `sign1-tests`, `sign-tests`, `mac0-tests`, `mac-tests`, `ecdsa-examples`, `eddsa-examples`, `hmac-examples`, `encrypted-tests`, `enveloped-tests`, `aes-gcm-examples`, `chacha-poly-examples`, `countersign`, `countersign1`, `hkdf-hmac-sha-examples`, `aes-wrap-examples`, `ecdh-direct-examples`, `ecdh-wrap-examples` and `X25519-tests`; `x509-examples` (`signed-01` to `signed-05` and the `alice.der` and `ca.der` certificates they carry); and `RFC8152` (`Appendix_B`, `Appendix_C_3_1` to `Appendix_C_3_4` and `Appendix_C_5_2` to `Appendix_C_5_4`).

`chacha-poly-examples/chacha-poly-enc-01.json` gives its `AAD_hex` with the context `"Encrypt1"`. Its tag verifies under `"Encrypt0"` (RFC 9052 §5.3), so `VectorTests` compares the AAD with that.

They are released under the Unlicense; see `LICENSE`.
