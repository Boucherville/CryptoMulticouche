# AFKM-256 v1 — Adaptive Fractal Key Mesh

[![CI](https://github.com/Boucherville/CryptoMulticouche/actions/workflows/ci.yml/badge.svg)](https://github.com/Boucherville/CryptoMulticouche/actions/workflows/ci.yml)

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
| Fichiers de clés | `root.key` et `state.json` chiffrés par mot de passe (scrypt + AES-256-GCM), écriture atomique | `afkm/keystore.py` |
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

**Mots de passe** : `root.key` et `state.json` sont chiffrés (scrypt, N=2^17,
puis AES-256-GCM). Chaque rôle a son propre mot de passe, demandé à la saisie
(`init` le demande deux fois). Pour les scripts, les variables d'environnement
`AFKM_SENDER_PASSWORD` et `AFKM_RECIPIENT_PASSWORD` le remplacent ; attention,
une variable d'environnement est lisible par les autres processus de la session.
Un mauvais mot de passe ne modifie rien. Les fichiers de clés des versions
précédentes (en clair) doivent être recréés avec `init`.

Chaque commande accepte un dossier en dernier argument :
`init [DOSSIER_EMETTEUR] [DOSSIER_DESTINATAIRE]`, `encrypt FICHIER [DOSSIER_EMETTEUR]`,
`decrypt FICHIER [DOSSIER_DESTINATAIRE]`. Par défaut : `keys\sender` et
`keys\recipient` (ignorés par git).

**Fonctionnement du ratchet** : `recipient\root.key` contient `root0`
(côté destinataire) et `sender\state.json` la clé de l'époque courante
(côté émetteur). Après `init`, ces deux dossiers sont destinés à des machines
différentes : l'émetteur ne peut pas déchiffrer les anciens fichiers. Chaque `encrypt` chiffre sous la clé de l'époque n, écrit
n dans le conteneur, puis avance l'état à n+1 et écrase l'ancienne clé.
`decrypt` relit n et dérive la clé par `key_at(root0, n)`. La racine Merkle est
vérifiée en une première passe (sans clé), puis le déchiffrement se fait segment
par segment vers un fichier temporaire, renommé seulement en cas de succès. Un fichier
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

Fichier de 100 Mo (`fsutil file createnew data\bigfile.bin 104857600`),
2 exécutions de la CLI (Python 3.12, Windows 11) :

| Commande | Durée | Pic mémoire |
|---|---|---|
| `encrypt` | 1,0 s | 151 Mo |
| `decrypt` | 0,7 – 0,8 s | 150 Mo |

- Le traitement est **en flux** : un segment de 1 Mo à la fois. Le pic mémoire
  ne dépend pas de la taille du fichier (même valeur, 151 Mo, pour un fichier de
  quelques octets) ; il vient surtout de scrypt (128 Mo) qui protège les clés.
  Avant le passage en flux, `encrypt` et `decrypt` montaient à ~424 Mo pour 100 Mo.
- Les durées incluent le démarrage de Python et le déverrouillage des clés par
  scrypt (~0,3 s ; `encrypt` le fait deux fois : lecture puis réécriture de l'état).
- Le conteneur `.afkm` pèse 3 438 octets de plus que l'original (46 octets
  d'en-tête + 32 octets par segment de 1 Mo). Le fichier déchiffré est identique
  à l'original (`cmp`).

```powershell
$env:AFKM_SENDER_PASSWORD="..."; $env:AFKM_RECIPIENT_PASSWORD="..."
python afkm\main.py init keys\s keys\r
Measure-Command { python afkm\main.py encrypt data\bigfile.bin keys\s }
Measure-Command { python afkm\main.py decrypt data\bigfile.bin.afkm keys\r }
```

## Limites connues

- **Le ratchet protège l'émetteur, pas le destinataire** : qui vole `root0`
  ouvre tous les fichiers. Détails et autres limites : [THREAT_MODEL.md](THREAT_MODEL.md).
- `init` crée les deux dossiers côte à côte ; il faut ensuite déplacer
  `keys\recipient` vers le destinataire (et le supprimer de la machine de
  l'émetteur). Un mot de passe faible reste attaquable par force brute si le
  fichier de clé est volé.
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
ratchet côté destinataire (voir `THREAT_MODEL.md`).

## Licence

[MIT](LICENSE). Fourni sans aucune garantie : voir l'avertissement en tête de ce fichier.

Contributions : voir [CONTRIBUTING.md](CONTRIBUTING.md).
Sécurité : voir [SECURITY.md](SECURITY.md).
Historique : voir [CHANGELOG.md](CHANGELOG.md).
