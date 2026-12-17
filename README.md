# Sonamirror secure channel, version 1

This document describes how two devices on a local network pair, authenticate each other and encrypt
their connection. Sonamirror and Sonascore Keys use this channel. It is published so that anyone can
review the cryptographic design.

The channel composes published building blocks:

| Building block | Specification |
|---|---|
| SPAKE2 password-authenticated key exchange | RFC 9382; Abdalla and Pointcheval, CT-RSA 2005 |
| 2048-bit MODP group 14 | RFC 3526 |
| SHA-256 | FIPS 180-4 |
| HMAC | RFC 2104 |
| HKDF | RFC 5869 |
| AES-256-GCM | FIPS 197, NIST SP 800-38D |

SPAKE2 is used here in a MODP group with its own constants M and N, key schedule and confirmation
messages. They are specified below and are not interoperable with the RFC 9382 ciphersuites.

In this document the **viewer** is the device that opens the connection and the **sender** is the device
that accepts it. In Sonascore Keys the phone or tablet is the viewer and the PC is the sender. `V→S`
means viewer to sender. `‖` is concatenation and `len‖x` is `x` preceded by its length as a u32.

## 1. Framing

Every message on the TCP connection is `u32 length` (big-endian) followed by `length` bytes of body
(at most 8 MiB; during the handshake at most 4 KiB, so that nobody unauthenticated can make a device
allocate more).
- **Handshake (plaintext):** body = `u8 type` + payload, a UTF-8 JSON object. Binary fields are base64.
- **After the handshake (encrypted):** body = AES-256-GCM(key of this direction,
  IV = 4 zero bytes ‖ `u64` frame counter, big-endian) over `u8 type` + payload, with the 16-byte tag
  appended. No associated data. Each direction has its own key and its own counter, starting at 0 and
  increasing by one per frame. A frame that fails to open ends the connection.

All integers in binary payloads are big-endian.

## 2. Handshake

A viewer connects to a sender and opens with HELLO. There are three modes:

| Mode | When | What the people do |
|---|---|---|
| `resume` | Both devices paired before | Nothing |
| `ask` | First pairing (the default) | The sender's person presses **Allow**; both screens show the same 4-digit check number |
| `pair` | First pairing, fallback | The viewer's person types the 6-digit code shown on the sender |

A pairing is stored on both devices under the other's `id`. When the sender no longer knows it, `resume`
is answered with `unknown`. That answer is unauthenticated, so the viewer asks for approval again (`ask`
mode) and replaces its stored secret only after a new pairing succeeds.

**The viewer checks the sender's `id`.** When it connects to a known device, it compares `id` in WAITING
and WELCOME with the id it expects. On a mismatch it stops at once with the local reason `other_device`,
before anything is decided, asked or stored. Connecting by address alone (no id known) skips the check.

**Limits before authentication (senders):** at most 4 handshakes at a time (more connections are closed
at once), one approval question per viewer `id` per 10 s (`busy` otherwise).

When a new pairing is made, the viewer's person may untick "Remember this device": CONFIRM then carries
`keep: false`, and both devices hold that pairing only in memory. A missing `keep` means `true`.

### Messages

| Type | Name | Direction | Payload |
|---|---|---|---|
| 0x01 | HELLO | V→S | `proto`, `id`, `name`, `mode`, `nonce` (32 random bytes); `share` X in pair mode; `commit` = SHA-256(X) in ask mode |
| 0x06 | WAITING | S→V | ask mode only: `proto`, `id`, `name`, `nonce`, `share` Y |
| 0x07 | REVEAL | V→S | ask mode only: `share` X (must hash to `commit`) |
| 0x02 | WELCOME | S→V | `proto`, `id`, `name`, `nonce`, `result`; if `result` = `ok`: `confirm`, and `share` Y in pair mode |
| 0x03 | CONFIRM | V→S | `confirm`; after a new pairing (ask or pair) also `keep` (bool, default true) |
| 0x05 | ACCEPT | S→V | `{}`; encryption starts after this message in both directions |
| 0x04 | REJECT | S→V | `reason` |

`result` / `reason` values: `ok`, `unknown` (no pairing for this viewer), `denied`, `timeout` (nobody
answered within 60 s), `busy` (another request is waiting), `no_code` (code pairing not open),
`locked` (5 wrong codes within 10 minutes: 60 s pause), `code` (wrong code), `bad_commit`, `bad_share`,
`bad_proof`, `proto`, `mode`. `other_device` is never sent; it is the viewer's own reason for an `id`
mismatch (see above).

### Cryptography

- **Group:** RFC 3526 group 14 (2048-bit MODP), p, q = (p − 1) / 2, g = 2. Group elements travel as
  256 bytes, big-endian.
- **SPAKE2** with the viewer as side A: `M` and `N` are hashed into the group:
  `x = SHA-256(label ‖ 0x00) ‖ SHA-256(label ‖ 0x01) ‖ …` (first 288 bytes or more) mod p, squared mod p,
  with label `sonamirror-v1 SPAKE2 M` or `… N`. Password scalar
  `w = SHA-256("sonamirror-v1 code" ‖ code) mod q`. Secret exponents are 256 random bits.
  X = gˣ·Mʷ, Y = gʸ·Nʷ, K = (Y·N⁻ʷ)ˣ = (X·M⁻ʷ)ʸ. A share is rejected unless 1 < share < p − 1 and
  shareᵠ = 1 (mod p).
- In **ask** mode the password is the fixed string `sonamirror-ask`, so SPAKE2 is plain Diffie-Hellman.
  The person's approval authenticates. The commitment in HELLO keeps someone in the middle from choosing
  shares that make the two check numbers agree.
- **Transcript** `th` = SHA-256 over length-prefixed (u32) parts: `sonamirror-v1`, mode, viewer id,
  sender id, viewer nonce, sender nonce, X, Y (empty in resume mode).
- **Pairing secret** (pair and ask): `HKDF-SHA256(ikm = SHA-256(len‖K ‖ len‖w), salt = th, info = "pair", 32)`,
  with K and w as 256-byte big-endian values.
- **Check number** (ask): `u32(HMAC-SHA256(pairing secret, "check")[0..4]) mod 10000`, shown with 4 digits.
- **Session keys:** `HKDF-SHA256(ikm = pairing secret, salt = th, info = "session", 96)` →
  confirm key (32) ‖ key viewer→sender (32) ‖ key sender→viewer (32).
- **Proofs:** sender `confirm` = HMAC(confirm key, "sender" ‖ th); viewer `confirm` = HMAC(confirm key, "viewer" ‖ th).
- A code attempt that fails in any way (wrong proof, or the viewer hangs up after WELCOME) counts as
  one guess; the sender then shows a new code.

## 3. Remembered pairings in Sonascore Keys

Sonascore Keys uses the modes `ask` and `resume`. All frames in this section are sent after ACCEPT and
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
