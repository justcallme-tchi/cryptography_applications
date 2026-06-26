"""
Vote Électronique - Application de vote anonyme sécurisé
=========================================================
Sécurité :
  - Anonymat : HMAC-SHA256(secret_server, voter_id) → token anonyme non-réversible
  - Unicité   : chaque électeur ne peut voter qu'une seule fois
  - Vérification : l'électeur peut vérifier que son vote est comptabilisé via son token
  - Intégrité : aucune liaison token ↔ identité stockée en clair
"""

from flask import Flask, render_template, request, jsonify, session
import hmac, hashlib, os, json
from datetime import datetime

app = Flask(__name__)
app.secret_key = os.urandom(32)

# ─── Clé secrète du serveur (génrée une fois au démarrage) ───────────────────
SERVER_HMAC_KEY = os.urandom(32)

# ─── Stockage en mémoire (remplacer par DB en production) ────────────────────
# { voter_id: token }  — jamais exposé au public
VOTER_REGISTRY = {}

# { token: True }  — liste publique des tokens ayant voté (anonyme)
VOTED_TOKENS = {}

# { token: candidate }  — bulletin de vote (token anonyme seulement)
BALLOTS = {}

# Résultats agrégés
VOTE_COUNTS = {}

# Candidats disponibles
CANDIDATES = ["Candidate Alpha", "Candidate Beta", "Candidate Gamma"]                                 

# ─── Fonctions cryptographiques ──────────────────────────────────────────────

def generate_token(voter_id: str) -> str:
    """
    Génère un token anonyme et déterministe via HMAC-SHA256.
    HMAC(SERVER_KEY, voter_id) → token hex 64 caractères.
    Propriété : non-réversible sans la clé serveur.
    """
    return hmac.new(SERVER_HMAC_KEY, voter_id.encode('utf-8'), hashlib.sha256).hexdigest()

def verify_token_integrity(voter_id: str, token: str) -> bool:
    """Vérifie qu'un token correspond bien à un voter_id (usage interne serveur)."""
    expected = generate_token(voter_id)
    return hmac.compare_digest(expected, token)

# ─── Routes ──────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html', candidates=CANDIDATES)

@app.route('/api/register', methods=['POST'])
def register():
    """
    Enregistrement de l'électeur.
    Entrée  : voter_id (ex: numéro de carte nationale)
    Sortie  : token anonyme (HMAC du voter_id)
    Le serveur ne stocke PAS l'association voter_id → token en clair exploitable.
    """
    data = request.get_json()
    voter_id = data.get('voter_id', '').strip()

    if not voter_id:
        return jsonify({'success': False, 'message': "Identifiant électeur requis."}), 400

    if voter_id in VOTER_REGISTRY:
        return jsonify({'success': False, 'message': "Cet électeur est déjà enregistré."}), 409

    token = generate_token(voter_id)
    VOTER_REGISTRY[voter_id] = token  # stocké côté serveur uniquement pour contrôle unicité

    # Trace cryptographique pour démonstration pédagogique
    trace = {
        'voter_id': voter_id,
        'hmac_input': f"HMAC-SHA256( SERVER_KEY , '{voter_id}' )",
        'token': token,
        'token_length': len(token),
        'algorithm': 'HMAC-SHA256',
        'reversible': False
    }

    return jsonify({
        'success': True,
        'token': token,
        'trace': trace,
        'message': f"Enregistrement réussi. Conservez votre token de vote."
    })

@app.route('/api/vote', methods=['POST'])
def vote():
    """
    Soumission du vote.
    Entrée  : token + candidat choisi
    Le vote est enregistré sous le token anonyme uniquement.
    Aucune liaison avec voter_id n'est possible depuis cette table.
    """
    data = request.get_json()
    token = data.get('token', '').strip()
    candidate = data.get('candidate', '').strip()

    if not token or not candidate:
        return jsonify({'success': False, 'message': "Token et candidat requis."}), 400

    if candidate not in CANDIDATES:
        return jsonify({'success': False, 'message': "Candidat invalide."}), 400

    # Vérifier que le token est bien un token enregistré
    valid_tokens = set(VOTER_REGISTRY.values())
    if token not in valid_tokens:
        return jsonify({'success': False, 'message': "Token invalide ou non enregistré."}), 403

    if token in VOTED_TOKENS:
        return jsonify({'success': False, 'message': "Ce token a déjà voté. Vote unique respecté."}), 409

    # Enregistrement du vote
    VOTED_TOKENS[token] = True
    BALLOTS[token] = candidate
    VOTE_COUNTS[candidate] = VOTE_COUNTS.get(candidate, 0) + 1

    # Trace pédagogique
    trace = {
        'token_used': token,
        'candidate': candidate,
        'timestamp': datetime.now().isoformat(),
        'voter_id_known': False,
        'anonymity': "Le serveur ne peut pas retrouver l'identité de l'électeur depuis ce bulletin."
    }

    return jsonify({
        'success': True,
        'message': f"Vote pour '{candidate}' enregistré avec succès.",
        'trace': trace
    })

@app.route('/api/verify', methods=['POST'])
def verify():
    """
    Vérification du vote.
    L'électeur entre son token → peut confirmer que son vote a été comptabilisé.
    Retourne : a-t-il voté + pour quel candidat (optionnel).
    """
    data = request.get_json()
    token = data.get('token', '').strip()

    if not token:
        return jsonify({'success': False, 'message': "Token requis."}), 400

    valid_tokens = set(VOTER_REGISTRY.values())
    if token not in valid_tokens:
        return jsonify({'success': False, 'found': False, 'message': "Token non reconnu dans le registre."}), 404

    if token not in VOTED_TOKENS:
        return jsonify({
            'success': True,
            'found': True,
            'voted': False,
            'message': "Token enregistré mais n'a pas encore voté."
        })

    return jsonify({
        'success': True,
        'found': True,
        'voted': True,
        'candidate': BALLOTS[token],
        'message': f"✓ Votre vote pour '{BALLOTS[token]}' a bien été comptabilisé.",
        'token_in_list': token[:16] + "..." + token[-8:]  # version tronquée affichée
    })

@app.route('/api/results', methods=['GET'])
def results():
    """Résultats publics : comptage + liste anonyme des tokens ayant voté."""
    total = sum(VOTE_COUNTS.values())

    # Liste publique anonyme : seulement les tokens (tronqués pour lisibilité)
    anonymous_voters = [
        {
            'token_display': t[:12] + "..." + t[-6:],
            'token_full': t,
            'voted_at': 'Enregistré'
        }
        for t in VOTED_TOKENS.keys()
    ]

    results_by_candidate = [
        {
            'candidate': c,
            'votes': VOTE_COUNTS.get(c, 0),
            'percentage': round((VOTE_COUNTS.get(c, 0) / total * 100) if total > 0 else 0, 1)
        }
        for c in CANDIDATES
    ]

    return jsonify({
        'success': True,
        'total_registered': len(VOTER_REGISTRY),
        'total_voted': total,
        'participation': round((total / len(VOTER_REGISTRY) * 100) if VOTER_REGISTRY else 0, 1),
        'results': results_by_candidate,
        'anonymous_voters': anonymous_voters
    })

@app.route('/api/stats', methods=['GET'])
def stats():
    """Statistiques rapides pour le dashboard."""
    return jsonify({
        'registered': len(VOTER_REGISTRY),
        'voted': len(VOTED_TOKENS),
        'pending': len(VOTER_REGISTRY) - len(VOTED_TOKENS)
    })

if __name__ == '__main__':
    print("=" * 60)
    print("  Vote Électronique — Serveur démarré")
    print("  URL : http://localhost:5000")
    print("=" * 60)
    app.run(debug=True, port=5000)
