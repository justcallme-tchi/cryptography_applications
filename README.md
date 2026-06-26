# Applied Cryptography — Technical Documentation

## Project Structure

```
crypto_apps/
├── vote_electronique/
│   ├── app.py              ← Flask server + crypto logic
│   ├── requirements.txt
│   └── templates/
│       └── index.html      ← Web interface
│
├── uav_comms/
│   ├── app.py              ← Flask server + SocketIO + crypto
│   ├── requirements.txt
│   └── templates/
│       ├── uav.html        ← Drone Alpha-7 panel
│       └── gcs.html        ← Ground Control Station panel
│
```

---

## App 1 — Electronic Voting System

### Setup
```bash
cd vote_electronique
pip install -r requirements.txt
python app.py
# → http://localhost:5000
```

### Cryptographic Architecture

**Problem to solve:** How can a voter verify that their ballot was counted, without revealing who voted for what?

**Solution:** HMAC-SHA256 as an anonymous token derivation function.

```
voter_id  ──[HMAC-SHA256(SERVER_KEY)]──→  token (64 hex chars)
```

**Guaranteed properties:**
- **Anonymity**: the token is non-reversible without the server key
- **Uniqueness**: each voter_id always generates the same token (deterministic)
- **Verifiability**: the voter can verify their token in the public list
- **No double voting**: a token can only vote once

**API Endpoints:**
| Route | Method | Description |
|-------|--------|-------------|
| `/api/register` | POST | Registration → token generation |
| `/api/vote` | POST | Submit a vote using the token |
| `/api/verify` | POST | Verify that a token has voted |
| `/api/results` | GET | Public results + anonymous list |

---

## App 2 — UAV ↔ Ground Station (Secure Communication)

### Setup
```bash
cd uav_comms
pip install -r requirements.txt
python app.py
# → http://localhost:5001
# UAV : http://localhost:5001/uav  (open in Tab 1)
# GCS : http://localhost:5001/gcs  (open in Tab 2)
```

### Full Cryptographic Stack

#### 1. ECDH Curve25519 — Key Exchange
```
UAV generates : (priv_uav, pub_uav)
GCS generates : (priv_gcs, pub_gcs)

shared_secret = ECDH(priv_uav, pub_gcs)
             = ECDH(priv_gcs, pub_uav)   ← same result!

session_key = HKDF-SHA256(shared_secret, salt="UAV-GCS-SALT-2025")
```

#### 2. Ed25519 — Authentication / Signature
```
UAV signs each message:
  signature = Ed25519Sign(priv_uav, message)

GCS verifies:
  Ed25519Verify(pub_uav, message, signature) → OK / FAIL
```

#### 3. AES-256-GCM — Authenticated Symmetric Encryption
```
nonce    = random(96 bits)   ← unique per message
AAD      = "UAV-GCS-MSG-XXXX"

ciphertext, tag = AES_GCM_Encrypt(session_key, nonce, plaintext, AAD)
```

#### 4. HMAC-SHA256 — Packet Integrity
```
packet = nonce || ciphertext
hmac   = HMAC-SHA256(session_key, packet)
```

#### 5. Feistel Network (Educational Demonstration)
```
Plaintext → split into (L0, R0)
For i = 1..4:
    F_i   = SHA256(R_{i-1} XOR subkey_i)[:n]
    L_i   = R_{i-1}
    R_i   = L_{i-1} XOR F_i
Ciphertext = L_4 || R_4
```

### Encrypted Packet Format (Wire Format)
```json
{
  "nonce":      "96-bit hex",
  "ciphertext": "AES-256-GCM encrypted + tag",
  "signature":  "Ed25519 64-byte hex",
  "hmac":       "SHA256 64-char hex",
  "aad":        "UAV-GCS-MSG-0001",
  "counter":    1
}
```

### Communication Protocol
```
[UAV]                          [GCS]
  |                              |
  |── ECDH pub_uav ────────────→ |
  |← ECDH pub_gcs ────────────-──|
  |                              |
  | (compute shared_secret)      | (compute shared_secret)
  | (derive session_key)         | (derive session_key)
  |                              |
  |── [ENCRYPTED] message ─────→ |  ← AES-256-GCM encryption
  |                              |    Ed25519 signature
  |                              |    HMAC-SHA256
  |                              |
  |                              | → decryption + verification
  |← [ENCRYPTED] ACK/CMD ────────|
```

---

## Demo Sequence

### App 1 (3–4 min)
1. Open http://localhost:5000
2. Register 3 different voters → show the generated HMAC tokens
3. Vote with 2 of them → show the cryptographic trace
4. Verify votes via tokens
5. Display public results + anonymous voter list

### App 2 (4–5 min)
1. Open UAV and GCS in two side-by-side tabs
2. On UAV: click "① GENERATE KEYS" → walk through the displayed ECDH keys
3. Click "② ECDH EXCHANGE" → walk through the shared secret and session key
4. Send a GPS message from the drone → show:
   - The plaintext
   - The AES-GCM ciphertext (unreadable)
   - Reception on the GCS side with automatic decryption
   - All 3 security checks (HMAC ✓, Signature ✓, GCM Tag ✓)
5. Show the Feistel table at the bottom of the UAV panel
6. Send a reply from the GCS

---

## References
- RFC 7748 — Elliptic Curves for Diffie-Hellman Key Agreement
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (Ed25519)
- NIST FIPS 197 — Advanced Encryption Standard (AES)
- RFC 5116 — An Interface and Algorithms for Authenticated Encryption (GCM)
- RFC 2104 — HMAC: Keyed-Hashing for Message Authentication