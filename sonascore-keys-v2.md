# Sonascore Keys secure channel, version 2

This document describes how a phone or tablet with Sonascore Keys pairs with Sonascore on a Windows PC,
how both authenticate each other and how they encrypt their connection on the local network. It applies to
Sonascore Keys 1.0. Keys and Sonamirror do not pair with each other.

| Building block | Specification |
|---|---|
| ECDH on P-256, ephemeral | FIPS 186-5, NIST SP 800-56A |
| SHA-256 | FIPS 180-4 |
| HMAC | RFC 2104 |
| HKDF | RFC 5869 |
| AES-256-GCM | FIPS 197, NIST SP 800-38D |

The algorithms come from the operating system or its standard platform libraries: CryptoKit on iOS and
iPadOS, the Java cryptography providers on Android and .NET on Windows.

The **viewer** is the phone or tablet, which opens the connection. The **sender** is the PC. `V→S` means
viewer to sender, `‖` is concatenation and `len‖x` is `x` preceded by its length as a big-endian u32.

## 1. Framing

Every message on the TCP connection is `u32 length` (big-endian) followed by `length` bytes of body: at
most 4 KiB during the handshake, at most 8 MiB afterwards (application messages: 32 KiB).

- **Handshake (plaintext):** body = `u8 type` + a UTF-8 JSON object. Binary fields are base64.
- **After ACCEPT (encrypted):** body = AES-256-GCM(key of this direction, IV = 4 zero bytes ‖ `u64` frame
  counter, big-endian) over `u8 type` + payload, with the 16-byte tag appended. No associated data. Each
  direction has its own key and its own counter, starting at 0 and increasing by one per frame. A frame
  that fails to open ends the connection.

## 2. Handshake

| Mode | When | What the person does |
|---|---|---|
| `ask` | First pairing | Compares the 4-digit number on both screens and confirms on the PC |
| `resume` | Both devices paired before | Nothing |

| Type | Name | Direction | Payload |
|---|---|---|---|
| 0x01 | HELLO | V→S | `proto` = 2, `id`, `name`, `mode`, `nonce` (32 random bytes); in `ask` also `commit` = SHA-256(X) |
| 0x06 | WAITING | S→V | `ask` only: `proto`, `id`, `name`, `nonce` (32 random bytes), `share` Y |
| 0x07 | REVEAL | V→S | `ask` only: `share` X, which must hash to `commit` |
| 0x02 | WELCOME | S→V | `proto`, `id`, `name`, `nonce`, `result`; if `result` = `ok` also `confirm` |
| 0x03 | CONFIRM | V→S | `confirm`; after a new pairing also `keep` |
| 0x05 | ACCEPT | S→V | `{}`; encryption starts after this message in both directions |
| 0x04 | REJECT | S→V | `reason` |

The viewer compares the `id` in WAITING and WELCOME with the PC named in the pairing link or in its stored
pairing, and stops on a mismatch.

### Cryptography

- **Shares:** X (viewer) and Y (sender) are fresh P-256 public keys for each `ask`, sent as uncompressed
  X9.63 points of 65 bytes. Anything that is not a point on the curve is rejected. Z is the x coordinate of
  the ECDH result, 32 bytes.
- **Transcript:** `th` = SHA-256 over length-prefixed (u32) parts: `sonascore-keys-v2`, mode, viewer id,
  sender id, viewer nonce, sender nonce, X, Y. X and Y are empty in `resume`.
- **Pairing secret** (`ask`): `HKDF-SHA256(ikm = Z, salt = th, info = "pair", 32)`. In `resume` it is the
  stored secret.
- **Check number** (`ask`): the first 4 bytes of HMAC-SHA256(pairing secret, `check`) as a big-endian u32,
  mod 10000, shown with 4 digits.
- **Session keys:** `HKDF-SHA256(ikm = pairing secret, salt = th, info = "session", 96)` →
  confirm key (32) ‖ key viewer→sender (32) ‖ key sender→viewer (32).
- **Proofs:** sender HMAC-SHA256(confirm key, `sender` ‖ th), viewer HMAC-SHA256(confirm key, `viewer` ‖ th),
  compared in constant time.

The commitment in HELLO fixes X before the viewer sees Y. Someone in the middle therefore cannot search
for a share that makes the two check numbers agree; each attempt succeeds with a chance of 1 in 10,000, and the
person at the PC must still confirm. `resume` uses fresh nonces but no new ECDH exchange.

## 3. Remembered pairings

All frames in this section are sent after ACCEPT and
are therefore encrypted. They add no cryptographic algorithm. They decide when a new pairing secret
replaces an old one.

| Type | Name | Direction | Payload |
|---|---|---|---|
| 0x43 | ACCESS_CHALLENGE | S→V | `{ "pairingId": "<uuid>" }`, new pairings only |
| 0x44 | ACCESS_TICKET | V→S | `{ "ticket": "<single-use ticket>" }` |
| 0x45 | ACCESS_GRANTED | S→V | empty |
| 0x41 | PAIRING_SAVED | V→S | empty |
| 0x42 | PAIRING_COMMITTED | S→V | empty |
| 0x40 | application message | both | UTF-8 JSON, at most 32 KiB |

1. The sender checks that the device may connect and answers ACCESS_GRANTED, or REJECT.
2. The viewer stores the new secret as *pending* beside its active one and sends PAIRING_SAVED.
3. The sender stores the new secret in place of the old one and sends PAIRING_COMMITTED.
4. Only then does the viewer make the pending secret active and delete the old one.

If the connection ends between steps 2 and 4, the viewer tries `resume` with the active secret and, when
the sender answers `unknown`, once with the pending one. When the sender answers `unknown` for every
stored secret, Sonascore Keys deletes them and needs a new pairing.

Stored secrets are protected by the operating system: an AES-GCM key in the Android Keystore, a
this-device-only Keychain item on iOS and iPadOS, and DPAPI for the current user on Windows.
