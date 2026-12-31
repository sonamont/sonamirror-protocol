# Sonamirror secure channel, version 2

This document describes how two devices on a local network pair, authenticate each other and encrypt their
connection in Sonamirror. The Apple apps speak only this version. Android
(since 1.1) and Windows apps that speak it also accept `resume` and `ask` of [version 1](sonamirror-v1.md) for devices that have not been updated.

| Building block | Specification |
|---|---|
| ECDH on P-256, ephemeral | FIPS 186-5, NIST SP 800-56A |
| SHA-256 | FIPS 180-4 |
| HMAC | RFC 2104 |
| HKDF | RFC 5869 |
| AES-256-GCM | FIPS 197, NIST SP 800-38D |

The algorithms come from the operating system or its standard platform libraries: CryptoKit on Apple
devices, the Java cryptography providers on Android and .NET on Windows. Where Android has no HKDF, it is
RFC 5869 on top of the platform's HMAC-SHA256.

The **viewer** opens the connection, the **sender** accepts it. `V→S` means viewer to sender, `‖` is
concatenation.

## 1. Framing

Every message on the TCP connection is `u32 length` (big-endian) followed by `length` bytes of body: at
most 4 KiB during the handshake, at most 8 MiB afterwards.

- **Handshake (plaintext):** body = `u8 type` + a UTF-8 JSON object. Binary fields are base64.
- **After ACCEPT (encrypted):** body = AES-256-GCM(key of this direction, IV = 4 zero bytes ‖ `u64` frame
  counter, big-endian) over `u8 type` + payload, with the 16-byte tag appended. No associated data. Each
  direction has its own key and its own counter, starting at 0 and increasing by one per frame. A frame
  that fails to open ends the connection.

## 2. Handshake

| Mode | When | What the people do |
|---|---|---|
| `resume` | Both devices paired before | Nothing |
| `ask` | First pairing (the default) | Compare the 6-digit check number; press **Allow** on the sender and **Same number** on the viewer |
| `link` | First pairing by QR code | Scan the QR code on the sender with the scanner inside the app |

| Type | Name | Direction | Payload |
|---|---|---|---|
| 0x01 | HELLO | V→S | `proto` = 2, `id`, `name`, `mode`, `nonce` (32 random bytes); `share` X in `resume` and `link`; `commit` = SHA-256(X) in `ask` |
| 0x06 | WAITING | S→V | `ask` only: `proto`, `id`, `name`, `nonce` (32 random bytes), `share` Y |
| 0x07 | REVEAL | V→S | `ask` only: `share` X, which must hash to `commit` |
| 0x02 | WELCOME | S→V | `proto`, `id`, `name`, `nonce`, `result`; if `result` = `ok` also `confirm`, and `share` Y in `resume` and `link` |
| 0x03 | CONFIRM | V→S | `confirm`; after a new pairing also `keep` |
| 0x05 | ACCEPT | S→V | `{}`; encryption starts after this message in both directions |
| 0x04 | REJECT | S→V | `reason` |

In `ask`, the `id`, `name` and `nonce` in WELCOME must equal those in WAITING.

**Link secret.** The QR code holds 16 bytes from the system's secure random generator. The secret exists only
in memory and only while the code is shown, and it works once. It counts only when the scanner inside the app
read it; a link opened from anywhere else serves as an address and leads to `ask`.

### Cryptography

- **Shares:** a fresh P-256 key pair per handshake in every mode, sent as an uncompressed X9.63 point of 65
  bytes. Any other form and any point that is not on the curve is rejected. Z is the x coordinate of the ECDH
  result, 32 bytes, big-endian, leading zeros kept.
- **PSK:** the stored pairing secret (32 bytes) in `resume`, the link secret (16 bytes) in `link`, empty in `ask`.
- **Transcript:** `th` = SHA-256 over length-prefixed (u32) parts: `sonamirror-v2`, mode, viewer id, sender
  id, viewer name, sender name, viewer nonce, sender nonce, X, Y.
- **Keys:** `ikm` = u32 length ‖ Z ‖ u32 length ‖ PSK. Each value is its own
  `HKDF-SHA256(ikm, salt = th, info, length)`:

| info | Length | Use |
|---|---|---|
| `sonamirror-v2 session` | 96 | confirm key ‖ key viewer→sender ‖ key sender→viewer (32 each) |
| `sonamirror-v2 pair` | 32 | the new pairing secret (`ask`, `link`) |
| `sonamirror-v2 check` | 8 | check number: big-endian u64 mod 1,000,000, shown with 6 digits (`ask`) |

- **Proofs**, compared in constant time: sender HMAC-SHA256(confirm key, `sender` ‖ th); viewer
  HMAC-SHA256(confirm key, `viewer` ‖ th ‖ k), where k is one byte: `01` for `keep` true and in `resume`,
  else `00`.

## 3. Properties

- `ask`: the commitment fixes one share before the other is seen, so someone in the middle has a chance of 1
  in 1,000,000 per attempt that both check numbers agree. Both people must still confirm.
- `link`: only a device that read the QR code can pair, and only the device that showed it can answer.
- `resume`: both sides prove the stored secret. The fresh ECDH exchange protects recorded sessions if that
  secret leaks later.
- Nothing before ACCEPT is trusted. An unauthenticated answer never deletes or changes a pairing.
