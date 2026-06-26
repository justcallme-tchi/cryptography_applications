# Applications Cryptographie — Documentation Technique

## Structure du Projet

```
crypto_apps/
├── vote_electronique/
│   ├── app.py              ← Serveur Flask + logique crypto
│   ├── requirements.txt
│   └── templates/
│       └── index.html      ← Interface web
│
├── uav_comms/
│   ├── app.py              ← Serveur Flask + SocketIO + crypto
│   ├── requirements.txt
│   └── templates/
│       ├── index.html      ← Page de lancement
│       ├── uav.html        ← Panneau Drone Alpha-7
│       └── gcs.html        ← Panneau Ground Control Station
│
└── launch_all.sh           ← Lanceur (bash)
```

---

## App 1 — Vote Électronique

### Démarrage
```bash
cd vote_electronique
pip install -r requirements.txt
python app.py
# → http://localhost:5000
```

### Architecture cryptographique

**Problème à résoudre :** Comment permettre à un électeur de vérifier que son vote a été comptabilisé, sans révéler qui a voté quoi ?

**Solution :** HMAC-SHA256 comme fonction de dérivation de token anonyme.

```
voter_id  ──[HMAC-SHA256(SERVER_KEY)]──→  token (64 hex chars)
```

**Propriétés garanties :**
- **Anonymat** : le token est non-réversible sans la clé serveur
- **Unicité** : chaque voter_id génère toujours le même token (déterministe)
- **Vérifiabilité** : l'électeur peut vérifier son token dans la liste publique
- **Double vote impossible** : un token ne peut voter qu'une seule fois

**Endpoints API :**
| Route | Méthode | Description |
|-------|---------|-------------|
| `/api/register` | POST | Enregistrement → génération du token |
| `/api/vote` | POST | Soumettre un vote avec son token |
| `/api/verify` | POST | Vérifier qu'un token a bien voté |
| `/api/results` | GET | Résultats publics + liste anonyme |

---

## App 2 — UAV ↔ Ground Station (Communication Sécurisée)

### Démarrage
```bash
cd uav_comms
pip install -r requirements.txt
python app.py
# → http://localhost:5001
# UAV : http://localhost:5001/uav  (ouvrir dans Onglet 1)
# GCS : http://localhost:5001/gcs  (ouvrir dans Onglet 2)
```

### Stack Cryptographique Complète

#### 1. ECDH Curve25519 — Échange de Clés
```
UAV génère : (priv_uav, pub_uav)
GCS génère : (priv_gcs, pub_gcs)

shared_secret = ECDH(priv_uav, pub_gcs)
             = ECDH(priv_gcs, pub_uav)   ← même résultat !

session_key = HKDF-SHA256(shared_secret, salt="UAV-GCS-SALT-2025")
```

#### 2. Ed25519 — Authentification / Signature
```
UAV signe chaque message :
  signature = Ed25519Sign(priv_uav, message)

GCS vérifie :
  Ed25519Verify(pub_uav, message, signature) → OK / FAIL
```

#### 3. AES-256-GCM — Chiffrement Symétrique Authentifié
```
nonce    = random(96 bits)   ← unique par message
AAD      = "UAV-GCS-MSG-XXXX"

ciphertext, tag = AES_GCM_Encrypt(session_key, nonce, plaintext, AAD)
```

#### 4. HMAC-SHA256 — Intégrité du Paquet
```
packet = nonce || ciphertext
hmac   = HMAC-SHA256(session_key, packet)
```

#### 5. Réseau de Feistel (Démonstration Pédagogique)
```
Plaintext → divisé en (L0, R0)
Pour i = 1..4 :
    F_i   = SHA256(R_{i-1} XOR subkey_i)[:n]
    L_i   = R_{i-1}
    R_i   = L_{i-1} XOR F_i
Ciphertext = L_4 || R_4
```

### Format du Paquet Chiffré (Wire Format)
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

### Protocole de Communication
```
[UAV]                          [GCS]
  |                              |
  |── ECDH pub_uav ────────────→ |
  |← ECDH pub_gcs ──────────────|
  |                              |
  | (calcul shared_secret)       | (calcul shared_secret)
  | (dérivation session_key)     | (dérivation session_key)
  |                              |
  |── [CHIFFRÉ] message ───────→ |  ← chiffrement AES-256-GCM
  |                              |    signature Ed25519
  |                              |    HMAC-SHA256
  |                              |
  |                              | → déchiffrement + vérification
  |← [CHIFFRÉ] ACK/CMD ─────────|
```

---

## Démonstration Vidéo — Séquence Recommandée

### App 1 (3-4 min)
1. Ouvrir http://localhost:5000
2. Enregistrer 3 électeurs différents → montrer les tokens HMAC générés
3. Voter avec 2 d'entre eux → montrer la trace cryptographique
4. Vérifier les votes via les tokens
5. Afficher les résultats publics + liste anonyme

### App 2 (4-5 min)
1. Ouvrir UAV et GCS dans deux onglets côte à côte
2. Sur UAV : cliquer "① GÉNÉRER CLÉS" → commenter les clés ECDH affichées
3. Cliquer "② ÉCHANGE ECDH" → commenter le secret partagé et la clé de session
4. Envoyer un message GPS depuis le drone → montrer :
   - Le texte en clair
   - Le ciphertext AES-GCM (illisible)
   - La réception côté GCS avec déchiffrement automatique
   - Les 3 vérifications (HMAC ✓, Signature ✓, GCM Tag ✓)
5. Montrer le tableau Feistel en bas du panneau UAV
6. Envoyer une réponse depuis le GCS

---

## Références
- RFC 7748 — Elliptic Curves for Diffie-Hellman Key Agreement
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (Ed25519)
- NIST FIPS 197 — Advanced Encryption Standard (AES)
- RFC 5116 — An Interface and Algorithms for Authenticated Encryption (GCM)
- RFC 2104 — HMAC: Keyed-Hashing for Message Authentication
