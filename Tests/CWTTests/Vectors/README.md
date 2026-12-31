# CWT test vectors

`rfc8392.json` holds the hex strings of RFC 8392 Appendix A, copied from the RFC text
(https://www.rfc-editor.org/rfc/rfc8392.txt):

| Key | RFC section | Content |
| --- | --- | --- |
| `claimsSet` | A.1 | The example Claims Set |
| `symmetric128Key`, `symmetric256Key`, `ecdsaP256Key` | A.2.1 to A.2.3 | COSE_Keys |
| `signed` | A.3 | COSE_Sign1 CWT, ES256 |
| `maced` | A.4 | CWT tag 61 around COSE_Mac0, HMAC 256/64 |
| `encrypted` | A.5 | COSE_Encrypt0, AES-CCM-16-64-128 |
| `nested` | A.6 | COSE_Encrypt0 around the A.3 CWT |
| `macedFloat` | A.7 | COSE_Mac0 with a floating-point `iat` |

The cose-wg/Examples `CWT` folder (commit 53c9d63) is not used: its A_3 and A_4 files differ
from the RFC (no `kid`, no CWT tag), so the RFC hex is the reference.
