# e2ee — End-to-End Encryption in Go

A from-scratch implementation of end-to-end encrypted chat based on protocols like Signal.

## Phase 1: ECDH + AES-256-GCM over a relay server

| Component      | Detail                                       |
| -------------- | -------------------------------------------- |
| Key agreement  | Curve25519 ECDH (ephemeral keys per session) |
| Key derivation | HKDF-SHA256                                  |
| Encryption     | AES-256-GCM (authenticated encryption)       |
| Transport      | TCP relay: all traffic flows through server  |
| Wire format    | Length-prefixed JSON frames                  |

### Architecture

Like Signal, clients never connect to each other directly. Everything goes through the relay server, but the server can't read any of it.

```bash
Alice                        Relay Server                         Bob
  |                               |                                |
  |── register (pub_A) ──────────►|                                |
  |                               |◄──────────── register (pub_B) ─|
  |── lookup bob ────────────────►|                                |
  |◄── {pubkey: pub_B} ───────────|                                |
  |                               |                                |
  |── relay → bob: eph_pub_A ────►| [RELAY] alice→bob 32 bytes     |
  |                               |  4a2f8b3c...  ← cannot decrypt |
  |                               |────────── relay → alice: eph_pub_B ─►|
  |◄── relay from bob: eph_pub_B ─|                                |
  |                               |                                |
  |  shared = ECDH(eph_priv_A, eph_pub_B)  ──── same on both sides ────  |
  |  session_key = HKDF(shared, "e2ee-v1")                         |
  |                               |                                |
  |── relay → bob: AES-GCM(msg) ─►| [RELAY] alice→bob 76 bytes     |
  |                               |  1c9e3d7b...  ← cannot decrypt |
  |                               |─────────────────────► bob decrypts|
```

**Why ephemeral keys?** The identity key registered with the server proves who you are, but the shared secret comes from throwaway ephemeral keys. Once a session ends those keys are gone therefore compromising the identity key later doesn't expose past messages (**forward secrecy**).

**What the server sees:** raw bytes it cannot decrypt, no plaintext ever.

### Run it

**Terminal 1: relay server:**

```bash
go run ./server
```

**Terminal 2: Bob (waits for connection):**

```bash
go run ./client -name bob
```

**Terminal 3: Alice (initiates):**

```bash
go run ./client -name alice -connect bob
```

### Example server output

```bash
relay server listening on :8080
[REGISTER]  bob joined
[REGISTER]  alice joined
[LOOKUP]    alice looked up bob
[RELAY]     alice      → bob        |  32 bytes | 4a2f8b3c1e9d7c6b...  ← cannot decrypt
[RELAY]     bob        → alice      |  32 bytes | 8b3e1f9d4c7a2e5b...  ← cannot decrypt
[RELAY]     alice      → bob        |  57 bytes | 1c9e3d7b4f2a8c6e...  ← cannot decrypt
[RELAY]     bob        → alice      |  73 bytes | 7a4b2d1c8e5f3a9b...  ← cannot decrypt
```

The relay handles delivery but is completely blind to the content, and that's E2EE.

## Phase 2: Symmetric Ratchet

Phase 1 had one flaw: a single static session key encrypts every message. Steal the key once, read everything.

The symmetric ratchet fixes this. The session key is never used directly for encryption: instead it seeds two **KDF chains** (one per direction). Each message advances its chain by one step, producing a fresh key that is immediately discarded.

```bash
Chain Key (CK)
     │
     ├─ HMAC(CK, 0x01) ──► Message Key 1  →  encrypt/decrypt msg 1, then destroy
     │
     └─ HMAC(CK, 0x02) ──► CK₁
               │
               ├─ HMAC(CK₁, 0x01) ──► Message Key 2  →  encrypt/decrypt msg 2, then destroy
               │
               └─ HMAC(CK₁, 0x02) ──► CK₂  →  ...
```

**Two chains, mirrored across peers:**

|               | Alice | Bob |
| ------------- | ----- | --- |
| Send chain    | k1    | k2  |
| Receive chain | k2    | k1  |

`k1` and `k2` are derived from the ECDH session key via HKDF. Alice's send chain is Bob's receive chain: they stay in sync automatically because TCP guarantees ordering.

**What this buys you:** an attacker who steals message key 5 learns nothing about messages 1–4 (already destroyed) or 6+ (not yet derived). This is **forward secrecy within a session**.

## Phase 3: Double Ratchet

Phase 2 left one weakness: the symmetric chain is deterministic. Steal the chain key at message 5 and you can compute every future key. The chain never recovers.

The Double Ratchet fixes this by adding a **DH ratchet** above the symmetric ratchet. Every message carries the sender's current DH public key in the header. When the receiver sees a key they haven't seen before, they:

1. Do `ECDH(old_dhs, new_dhr)` → feed into root chain → get a new **receiving** chain key
2. Generate a fresh DH keypair (`new_dhs`)
3. Do `ECDH(new_dhs, new_dhr)` → feed into root chain → get a new **sending** chain key

Now even if an attacker had the old chain key, they can't compute the new one since they'd need `new_dhs.private`, which never leaves the device.

```bash
Root Key (RK) ──────────────────────────────────────────────────────────
     │
     │  ECDH(alice_dhs₀, bob_dhr₀)
     ├──────────────────────────────► KDF_RK(RK₀) ──► RK₁ + CKs  [alice sends with dhs₀.pub]
     │
     │  Bob receives, sees new DH key (alice_dhs₀.pub):
     │  ECDH(bob_dhs₀, alice_dhs₀.pub)
     ├──────────────────────────────► KDF_RK(RK₁) ──► RK₂ + CKr  [bob recv chain]
     │  ECDH(bob_dhs₁, alice_dhs₀.pub)             ← fresh keypair
     ├──────────────────────────────► KDF_RK(RK₂) ──► RK₃ + CKs  [bob sends with dhs₁.pub]
     │
     │  Alice receives, sees new DH key (bob_dhs₁.pub):
     │  ... ratchet repeats, both sides alternate generating new keys ...
```

**What this buys you:** if an attacker breaks in and steals your chain key, the session heals itself after the next DH ratchet step. Future messages are safe again. This is called **break-in recovery** or **post-compromise security**.

### State per client

| Field | Role                                                                    |
| ----- | ----------------------------------------------------------------------- |
| `dhs` | Our current DH ratchet keypair — rotated on every ratchet step          |
| `dhr` | Their latest DH ratchet public key — read from incoming message headers |
| `rk`  | Root key — updated by every DH ratchet step via `KDF_RK`                |
| `cks` | Sending chain (symmetric ratchet)                                       |
| `ckr` | Receiving chain (symmetric ratchet)                                     |

### Initialisation asymmetry

- **Initiator** gets a sending chain immediately: they do a DH step with the peer's handshake key on startup.
- **Responder** has no sending chain until they receive the first message — that incoming DH key triggers their first ratchet step, producing both chains.

This mirrors Signal's behaviour: the initiator speaks first.
