# Sonamirror and Sonascore Keys secure channels

These documents describe how devices on a local network pair, authenticate each other and encrypt their
connection in two apps by Sonamont. They are published so that anyone can review the cryptographic design.

| Document | Used by |
|---|---|
| [Sonascore Keys, version 2](sonascore-keys-v2.md) | Sonascore Keys 1.0 and its connection to Sonascore for Windows |
| [Sonamirror, version 2](sonamirror-v2.md) | Current Sonamirror apps |
| [Sonamirror, version 1](sonamirror-v1.md) | Older Sonamirror apps; still accepted by Android and Windows apps with version 2 |

Both version 2 protocols combine ephemeral ECDH on P-256, HKDF-SHA256, HMAC-SHA256 and AES-256-GCM. They
share the framing but are separate protocols: Keys and Sonamirror do not pair with each other.

Last updated on 31 December 2026.
