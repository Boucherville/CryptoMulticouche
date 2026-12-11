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
| Ratchet | Chaque fichier est chiffré à une *époque* n ; la clé d'époque avance à sens unique (HKDF) après chaque chiffrement | `afkm/ratchet.py` |
| Conteneur `.afkm` | En-tête (magic, époque, nb de segments, racine Merkle) + segments ; la racine est vérifiée avant tout déchiffrement | `afkm/container.py` |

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
python afkm\main.py                          # démo en mémoire (2 fichiers, 2 époques)
python afkm\main.py data\bigfile.bin         # démo sur un fichier au choix
python afkm\main.py init                       # crée keys\sender\state.json et keys\recipient\root.key
python afkm\main.py encrypt data\sample.txt    # écrit data\sample.txt.afkm
python afkm\main.py decrypt data\sample.txt.afkm   # écrit data\sample.txt.dec
```

Chaque commande accepte un dossier en dernier argument :
`init [DOSSIER_EMETTEUR] [DOSSIER_DESTINATAIRE]`, `encrypt FICHIER [DOSSIER_EMETTEUR]`,
`decrypt FICHIER [DOSSIER_DESTINATAIRE]`. Par défaut : `keys\sender` et
`keys\recipient` (ignorés par git).

**Fonctionnement du ratchet** : `recipient\root.key` contient `root0`
(côté destinataire) et `sender\state.json` la clé de l'époque courante
(côté émetteur). Après `init`, ces deux dossiers sont destinés à des machines
différentes : l'émetteur ne peut pas déchiffrer les anciens fichiers. Chaque `encrypt` chiffre sous la clé de l'époque n, écrit
n dans le conteneur, puis avance l'état à n+1 et écrase l'ancienne clé.
`decrypt` relit n et dérive la clé par `key_at(root0, n)`. Un fichier
chiffré à l'époque n ne s'ouvre donc pas avec la clé d'une autre époque.

Sortie de la démo :

```text
Generating root key...
Encrypting segments...
Building Merkle tree...
Epochs: 0 -> 1 (sender now at 2)
Wrong-epoch key rejected (InvalidTag).
Encryption completed.
```

Dans VS Code, `F5` lance la configuration « AFKM » (`.vscode\launch.json`).

## Tests

```powershell
pytest -v
pytest -k fuzz -v        # 10 000 messages aléatoires
```

Les tests couvrent : aller-retour, ciphertext modifié, mauvaise clé,
mauvais nonce, ordre des segments, troncature, ratchet, Merkle, fuzzing,
conteneur (altérations, troncature), époques successives via la CLI et démo de bout en bout.

## Qualité

```powershell
pip install ruff bandit coverage mypy
ruff check . --exclude .venv
bandit -c pyproject.toml -r afkm
coverage run -m pytest ; coverage report
mypy afkm --strict
```

État actuel : ruff 0 erreur, bandit 0 issue, mypy strict propre,
couverture 99 %.

## Benchmark

Sur un fichier de 100 Mo (`fsutil file createnew data\bigfile.bin 104857600`),
`main.py` met environ 0,5 s, chiffrement **et** déchiffrement de vérification
inclus, soit ~400 Mo/s.

```powershell
Measure-Command { python afkm\main.py data\bigfile.bin }
```

## Limites connues

- `init` crée les deux dossiers côte à côte ; il faut ensuite déplacer
  `keys\recipient` vers le destinataire (et le supprimer de la machine de
  l'émetteur). Les clés sont stockées en clair, sans chiffrement par mot de passe.
- L'écrasement de l'ancienne clé est un simple réécriture de fichier, sans
  effacement sécurisé du support.
- Le décalage d'époque suppose que les deux côtés restent synchronisés ;
  retrouver l'époque n coûte n dérivations HKDF.
- La racine Merkle de l'en-tête détecte la corruption mais n'est pas signée :
  un attaquant pouvant réécrire tout le fichier peut en produire une valide
  (l'authentification GCM par segment l'empêche toutefois de forger du contenu).
- La sécurité réelle repose sur AES-256-GCM, HKDF-SHA256 et le générateur
  aléatoire du système. L'architecture de dérivation et de ratchet relève
  de la recherche, pas d'une preuve de sécurité.

## Pistes pour la v2

ML-KEM-1024, BLAKE3, signatures Ed25519, compression, multi-threading,
streaming sans charger le fichier en mémoire.
