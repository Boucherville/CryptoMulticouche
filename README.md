# AFKM-256 v1 — Adaptive Fractal Key Mesh

Prototype expérimental de chiffrement par segments en Python.

> ⚠️ **Prototype de recherche.** Ne pas utiliser pour protéger des données
> critiques sans audit cryptographique indépendant.

## Principe

| Brique | Rôle | Fichier |
|---|---|---|
| AES-256-GCM | Chiffrement authentifié de chaque segment (nonce aléatoire de 12 octets) | `afkm/crypto.py` |
| HKDF-SHA256 | Dérive une clé distincte par segment depuis la clé racine | `afkm/crypto.py` |
| AAD (index + nombre de segments) | Lie chaque segment à sa position : réordonner ou tronquer fait échouer l'authentification | `afkm/crypto.py` |
| Arbre de Merkle (SHA-256) | Engagement d'intégrité sur `nonce‖ciphertext` de tous les segments, vérifiable sans clé | `afkm/merkle.py` |
| Ratchet | Dérivation à sens unique `root → root'` (HKDF) | `afkm/ratchet.py` |

Les fichiers sont découpés en segments de 1 Mo.

## Installation (Windows / PowerShell)

Prérequis : Python 3.11+.

```powershell
cd D:\repos\CryptoMulticouche
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Utilisation

```powershell
python afkm\main.py                     # chiffre data\sample.txt
python afkm\main.py data\bigfile.bin    # chiffre un fichier au choix
```

Sortie attendue :

```text
Generating root key...
Encrypting segments...
Building Merkle tree...
Merkle root: <hex>
Ratchet: root0 != root1 != root2 -> True
Ratcheted key rejected (InvalidTag).
Encryption completed.
```

`main.py` chiffre le fichier, calcule la racine Merkle, avance le ratchet,
vérifie l'intégrité puis le déchiffrement, et contrôle que la clé après
ratchet ne peut pas ouvrir les données de l'époque 0.

Dans VS Code, `F5` lance la configuration « AFKM » (`.vscode\launch.json`).

## Tests

```powershell
pytest -v
pytest -k fuzz -v        # 10 000 messages aléatoires
```

Les tests couvrent : aller-retour, ciphertext modifié, mauvaise clé,
mauvais nonce, ordre des segments, troncature, ratchet, Merkle, fuzzing
et exécution de bout en bout de `main.py`.

## Qualité

```powershell
pip install ruff bandit coverage mypy
ruff check . --exclude .venv
bandit -c pyproject.toml -r afkm
coverage run -m pytest ; coverage report
mypy afkm --strict
```

État actuel : ruff 0 erreur, bandit 0 issue, mypy strict propre,
couverture 97 % (les lignes non couvertes sont les branches d'erreur
de `main.py`).

## Benchmark

Sur un fichier de 100 Mo (`fsutil file createnew data\bigfile.bin 104857600`),
`main.py` met environ 0,5 s, chiffrement **et** déchiffrement de vérification
inclus, soit ~400 Mo/s.

```powershell
Measure-Command { python afkm\main.py data\bigfile.bin }
```

## Limites connues

- Pas de format de conteneur : nonces et ciphertexts restent en mémoire,
  rien n'est écrit sur disque.
- Le ratchet n'est pas encore relié au chiffrement des fichiers : il est
  démontré en parallèle mais ne fait pas tourner la clé d'un fichier à l'autre.
- La racine Merkle n'est ni signée ni stockée ; elle n'a de valeur que
  transmise par un canal de confiance.
- La sécurité réelle repose sur AES-256-GCM, HKDF-SHA256 et le générateur
  aléatoire du système. L'architecture de dérivation et de ratchet relève
  de la recherche, pas d'une preuve de sécurité.

## Pistes pour la v2

ML-KEM-1024, BLAKE3, signatures Ed25519, compression, multi-threading,
conteneur binaire AFKM, ratchet intégré au flux de chiffrement.
