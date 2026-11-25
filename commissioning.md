# Commissioning (PKI / ECDH)

How a slave gets its per-slave AES-CCM key — the one `uart_simple.md` §3–§4
assumes already exists — without it ever being pre-shared or crossing the
bus. The key comes out of an authenticated ECDH agreement run during the
"Who wants `addr`?" exchange, gated by a push button on the slave. See
`uart_simple.md` §4.7 for how the derived key and epoch get handed off into
the main protocol once this finishes.

---

## 1. Trust model

`uart_simple.md` never defined how a slave's AES-CCM key gets established in
the first place — it only assumed one exists per slave (§3) and sits in
flash by boot time (§7). This is the first design for that gap: a
certificate issued by an offline root CA, so the key is derived locally on
each side instead of being generated once and copied into two places as a
shared secret.

The root CA's private key lives in a
[YubiHSM 2](https://www.yubico.com/se/product/yubihsm-2/), kept offline
except when a sub-CA cert needs signing or renewing (site commissioning, or
sub-CA key rotation) — it never touches a master or slave cert directly,
those are the sub CA's job (below). The root keypair is **P-256**, the same
curve as everything else in this design, chosen over P-384 for three
reasons:

- **The ATECC608's ECC engine is fixed to P-256.** With a P-256 root, every
  signature check in the whole chain — root→sub-CA and sub-CA→device — runs
  on hardware `Verify`. A P-384 root would force a bespoke, rarely-exercised
  software ECDSA-P384 verify onto the slave specifically, the one device in
  the system with no secure element at all and the least-audited crypto
  surface — that extra code path is a more realistic risk than the curve
  size.
- **128-bit security (P-256) is already far beyond any realistic classical
  attack** for this system's lifetime; the extra 64 bits P-384 buys over an
  offline, allow-list-revoked root isn't defending against a threat that's
  actually on the table. Neither curve resists a quantum adversary, so
  P-384 doesn't buy quantum resistance either — it trades code complexity
  for margin at a point that wasn't the weak one.
- **One curve everywhere means one crypto code path** to implement, test,
  and audit instead of two. Certs shrink slightly too: a sub-CA cert drops
  from 138 B to 106 B (same layout as a device cert), since its signature
  is now 64 B instead of 96 B.

The HSM signs sub-CA certs without ever exporting the key, so compromising
the host it's plugged into at signing time still doesn't yield the CA key.
Keep at least one wrapped backup (YubiHSM key export under a wrap key) in a
separate physical location — losing the only HSM means no new sites can
ever be added to this trust chain.

The root CA doesn't sign device certs directly. Each production site has its
own **sub CA**, and the root CA's only job is to sign that one sub-CA cert
per site — a rare event (site commissioning, or sub-CA key rotation). The
sub CA's private key lives in an ATECC608 on that site's signing fixture: it
never leaves the chip either, but unlike the root it's used every time a
device is programmed at that site, so it doesn't belong in the YubiHSM — the
ATECC608's non-exportable `GenKey`/`Sign` is the right tier of protection for
something used that often and kept on a factory floor rather than a vault.
A device's identity is therefore proved with a 2-cert chain: its own cert
signed by the site's sub CA, plus that sub CA's cert signed by the root.

| | Master | Slave |
|---|---|---|
| Identity keypair | P-256, generated inside the ATECC608 (`GenKey`); private key never leaves the chip | P-256, generated off-device at programming time; private key written to the same firewalled data flash as the AES key (`uart_simple.md` §7) |
| Certificate | `serial \| role \| pubkey \| signature`, same format and same size whether it's a device cert (signed by that site's sub CA) or a sub-CA cert (signed by the root) — both P-256 | same format, `role = slave` |
| Root CA public key | Locked ATECC608 data zone — a P-256 point, usable directly by the chip's own `Verify` command | Flash, loaded by the CSC like the AES key is today |

Root CA keypair (not held by either device): P-256, generated inside and
never exported from the YubiHSM 2.

Only the root CA's public key is a baked-in trust anchor; sub-CA public keys
are learned on the wire from the sub-CA cert in the chain and validated
against that root key every time, never cached as a second anchor.

The CA only ever sees public keys — it signs whatever the ATECC608 reports
for the master or a site's sub CA, and whatever the programmer reports for
each slave. One slave's identity key leaking exposes only that slave; it
does not expose the CA, the master, any sub CA, or any other slave's traffic
key.

Revocation has no CRL and no clock on this bus: the master keeps an
allow-list checked after signature verification, not instead of it. It can
block a single device serial, or — if a whole production site's ATECC608 is
suspected compromised — that site's sub-CA serial, which invalidates every
device cert that chains through it without touching the root or other
sites.

### Certificate format

Every cert — device or sub-CA — is the same flat, fixed-width layout, no
ASN.1:

| Field | Size | Contents |
|---|---|---|
| `serial` | 8 B | Opaque device/site identifier assigned at manufacture; the same value the master's allow-list matches against. Not a number, so no endianness to worry about. |
| `role` | 1 B | `1 = sub_ca`, `2 = master`, `3 = slave`. `0` is reserved/invalid, so an all-zero or truncated buffer never parses as a legitimate cert. |
| `pubkey` | 33 B | The subject's own public key: a SEC1-compressed P-256 point (1-byte `0x02`/`0x03` prefix + 32-byte big-endian x-coordinate). Every keypair in this design is P-256, root included. |
| `signature` | 64 B | Raw `r‖s`, big-endian P-256 (two 32-byte halves), fixed-width (zero-padded, no DER). Covers exactly the three fields above — nothing else, no additional "to-be-signed" wrapper. Always 64 B: the issuer differs (a sub CA for a device cert, the root for a sub-CA cert) but the curve never does. |

The issuer's identity isn't a field in the cert — it's implied by which key
verified the signature, i.e. by position in the chain. Both `pubkey` and
`signature` use the byte order SEC1/ECDSA already produce by default in
Mbed TLS and CryptoAuthLib, so no reformatting is needed between what the
crypto library emits and what goes on the wire.

A device cert and a sub-CA cert are the same size, `106 B`
(`8+1+33+64`), since both are signed with P-256. §4 has the resulting chain
and frame sizes.

## 2. Physical gate: the push button

Outside an armed window, a slave never parses commissioning frames — it
can't be nudged into re-commissioning without someone standing at the unit
and holding it there.

```
idle  → button pressed and HELD → ARMED, LED blinking
ARMED → button released early   → ABORT: discard ephemeral/derived material
                                   immediately, back to idle
ARMED → COMMIT_CONFIRM verified → LED solid ("success"); stays solid until
                                   the technician sees it and releases → idle
ARMED → T_max elapses (e.g. 2 min: stuck button or failed exchange) → ABORT
```

- The button is held for the whole exchange, not just pressed to trigger it:
  continuous presence proves the technician is still standing at this
  specific unit for every message in §3, not only the first one.
- Releasing early is a cancel, not a pause — nothing persists, whatever
  state existed is discarded, and a fresh `HELLO` is needed to try again.
- `T_max` is a safety net against a stuck button or a failed exchange that
  never reaches `COMMIT_CONFIRM`, not the normal way to disarm.
- Retries of HELLO/RESPONSE/CONFIRM are still free while held — nothing is
  persisted until `COMMIT_CONFIRM` verifies, so a garbled attempt just
  retries without releasing.
- The button is read as a held level, not a press/release edge pattern —
  ordinary switch debounce on the level is enough; no double-press or
  hold-timer gesture is needed since the hold itself is the signal.
- Commissioning needs two independent actions before anything changes: a
  technician triggers the master's commissioning tool for a proposed `addr`,
  *and* physically holds the button on that one slave. Neither alone is
  enough.
- If two slaves are armed at once and both answer the same broadcast
  `HELLO`, their replies collide on the wire (no CSMA) and the signature
  check fails on reassembly — safe, just arm one slave at a time.

## 3. Message flow

Ephemeral keys do the ECDH (forward secrecy); static identity keys only sign.

```
M → S   HELLO           | nonce_M | em_pub | addr (proposed) | M_chain
S → M   RESPONSE        | nonce_S | es_pub | S_chain | Sig_S(em_pub|es_pub|nonce_M|nonce_S|addr)
M → S   CONFIRM         | Sig_M(em_pub|es_pub|nonce_M|nonce_S|addr)
S → M   COMMIT_ACK                          4-byte CCM tag under K_slave, (EPOCH, SEQ=0)
M → S   COMMIT_CONFIRM                      4-byte CCM tag under K_slave, (EPOCH, SEQ=1)
```

`S_chain` / `M_chain` are each the 2-cert chain from §1: the device's own
cert plus its site's sub-CA cert. `M_chain` moved into `HELLO` rather than
`CONFIRM` on purpose — see step 1.

1. Slave (armed) verifies `M_chain` first — root → the sending site's sub CA
   → the master's device cert — **before** doing anything else. A bad or
   missing chain is dropped silently: no ECDH, no signature, and the
   slave's own identity is never revealed to whoever sent the `HELLO`. Only
   a chain that verifies is worth spending an ECDH and a static-key
   signature on.
2. Slave computes `Z = ECDH(es_priv, em_pub)`, signs the transcript —
   including the proposed `addr` — with its **static** identity key, and
   sends `S_chain`. Binding `addr` into the signature stops a relay from
   reusing a legitimate slave's agreement for a different address.
3. Master verifies `S_chain` the same way (root → that site's sub CA → the
   slave's device cert), then checks the device serial against the
   allow-list, then verifies `Sig_S`, then computes
   `Z = ECDH(em_priv, es_pub)` via the ATECC608 `ECDH` command.
4. Master signs the same transcript with its own identity key (ATECC608
   `Sign`) and sends just `Sig_M` — `M_chain` was already sent in `HELLO`
   and doesn't need to cross the wire twice.
5. Both sides derive
   `K_slave = HKDF(Z, salt = nonce_M‖nonce_S, info = "uart_simple" ‖ addr, 16 B)`
   and immediately erase `Z` and both ephemeral private keys.
6. Slave sends `COMMIT_ACK`, the first frame authenticated under `K_slave`
   — proof it derived the key. It does **not** persist anything or light the
   success LED yet.
7. Master verifies the tag; only then does it write `K_slave` into its slot
   table and reset that slot's SEQ to 0 (`uart_simple.md` §4.7), and replies
   with `COMMIT_CONFIRM` — also tagged under `K_slave` — as the signal the
   slave is waiting for.
8. Slave verifies `COMMIT_CONFIRM`, persists `(addr, epoch, K_slave)`, calls
   `uart_simple_slave_init(.., fresh_key = 1, ..)`, and only now lights the
   solid "success" LED. The technician releases the button.

`COMMIT_CONFIRM` is what makes "the unit reports success" trustworthy: the
slave never claims success from its own view of the handshake alone, only
after the master has verified `COMMIT_ACK` and durably committed its side
too. Any verification failure at any step, or an early button release:
discard all ephemeral/derived material, write nothing, retry while still
held or let `T_max` abort it.

## 4. Wire format

Commissioning rides on `TYPE = 0` to a reserved broadcast address
(`UART_SIMPLE_ADDR_BROADCAST`, proposed `0xFF` — excluded from the assignable
slave range, which the existing 252-slave ceiling already leaves room for).
That's what distinguishes it from a unicast READ/ANNOUNCE on the same TYPE
(`uart_simple.md` §2). Trailer is CRC-16, same as READ — no key exists yet
to MAC these frames; integrity of the exchange comes from the embedded
signatures, not the trailer.

`CONFIRM` is the one message small enough to fit one frame; `HELLO` and
`RESPONSE` now both carry a cert chain and need to be fragmented:

```
body = MSG_TYPE(1) | FRAG_IDX(1) | FRAG_TOTAL(1) | chunk (<= 60 B)
```

| Message | Payload | Bytes | Frames (60 B/chunk) |
|---|---|---|---|
| HELLO | `nonce_M(8) \| em_pub(33) \| addr(1) \| M_chain(212)` | 254 | 5 |
| RESPONSE | `nonce_S(8) \| es_pub(33) \| S_chain(212) \| Sig_S(64)` | 317 | 6 |
| CONFIRM | `Sig_M(64)` | 64 | 1 |
| COMMIT_ACK | existing ACK shape, empty body + 4-byte tag | 0 | 1 |
| COMMIT_CONFIRM | existing ACK shape, empty body + 4-byte tag | 0 | 1 |

Cert field layout is in §1. A chain (`S_chain`/`M_chain`) is the device
cert followed by its sub-CA cert, `106 + 106 = 212 B`. The receiver buffers
fragments in RAM and verifies only once `FRAG_IDX == FRAG_TOTAL - 1`; a bad
fragment just fails verification, nothing is reassembled incorrectly.

This is a custom flat format on purpose, not X.509 — considered and
rejected CryptoAuthLib-style "compressed certificates" (reconstructing an
X.509 cert from a template plus a few variable bytes), since that technique
saves space mainly by omitting the subject's public key, which the verifier
is assumed to already know from reading the chip directly. Here the whole
point of the cert is introducing an unknown device's key to a peer that has
never seen it before, so the public key can't be omitted — and without
that saving, X.509 reconstruction only adds an ASN.1 template engine on
both ends for no size benefit. Revisit only if something outside this bus
needs these certs to actually be X.509.

## 5. Residual risks specific to commissioning

- **Slave identity key lives in CPU flash, not a secure element** — same
  protection the AES key already relies on (`uart_simple.md` §7: firewalled
  data flash, no SWD in production), not a regression, but weaker than the
  master's ATECC608. Extracting one slave's flash lets an attacker
  impersonate that serial in a *future* commissioning (still needs the
  button pressed and, if used, blocked by the allow-list), not forge
  traffic for already-commissioned slaves.
- **A site's sub-CA ATECC608 is now a per-site high-value target** — its
  compromise lets an attacker mint certs for fake devices, but only ones
  that chain through that one sub CA, and only until its serial is pulled
  from the allow-list (§1). It doesn't expose the root, other sites, or any
  already-derived `K_slave`.
- **Allow-list is the only revocation path** — no CRL, no clock on this bus.
- **One-armed-slave-at-a-time is a procedural rule**, not something the
  protocol enforces; violating it fails safely (collision -> retry) rather
  than committing wrong state.
- **Button debounce/hold pattern is a hardware decision** (e.g. a 2 s hold
  vs. a double-press) — picked to avoid EMI or an accidental bump opening a
  commissioning window on a deployed slave; not fixed in this design.

## 6. Not implemented

- The minimal cert encode/decode and fragmentation/reassembly helpers.
- The `uart_simple_master_commission_*` / `uart_simple_slave_commission_*`
  API.
- The push-button debounce/LED state machine.
