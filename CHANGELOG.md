# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).
Première version : prototype de recherche, non audité.

## [Non publié]

### Ajouté
- Fichiers de clés (`root.key`, `state.json`) chiffrés par mot de passe :
  scrypt (N=2^17) puis AES-256-GCM, paramètres authentifiés, écriture atomique.
  Mots de passe saisis à l'invite ou via `AFKM_SENDER_PASSWORD` /
  `AFKM_RECIPIENT_PASSWORD`.
- `THREAT_MODEL.md` (brouillon).
- Chiffrement et déchiffrement **en flux** (`write_stream`, `decrypt_stream`) :
  mémoire indépendante de la taille du fichier (100 Mo : ~424 Mo -> ~151 Mo, dont
  128 Mo de scrypt). Même format `.afkm` qu'avant.
- Sorties écrites dans un fichier temporaire puis renommées : un échec
  d'authentification ne laisse aucun fichier partiel.
- Longueur de segment bornée (64 Mo) à la lecture d'un conteneur non fiable.

- **Ratchet côté destinataire** (`RecipientState`) : la clé d'un fichier est
  détruite après son déchiffrement (confidentialité persistante contre le vol de
  l'état du destinataire, rejeu refusé). Les fichiers peuvent arriver dans le
  désordre (clés sautées conservées, 1 000 au plus) ; écart d'époque limité à 1 000.
  Le clair est publié seulement après l'enregistrement de l'état ; en cas d'échec
  du renommage il reste dans `*.dec.tmp`.

### Modifié
- **Rupture** : le destinataire ne conserve plus `root0` : `recipient\root.key`
  est remplacé par `recipient\recipient.json`, et **un fichier ne se déchiffre
  qu'une fois**. Recréer les clés avec `init`.
- **Rupture** : les fichiers de clés en clair de la 0.1.0 ne sont plus lus ;
  recréer les clés avec `init`.
- `encrypt` enregistre l'état du ratchet avant d'écrire le fichier chiffré.

## [0.1.0] - 2026-12-11

### Ajouté
- Chiffrement par segments de 1 Mo en AES-256-GCM, avec une clé par segment
  dérivée par HKDF-SHA256 et une AAD liant l'index et le nombre de segments
  (réordonnancement et troncature détectés).
- Arbre de Merkle SHA-256 avec séparation de domaine feuilles/nœuds.
- Ratchet à sens unique : un fichier est chiffré à l'époque n, puis l'état
  avance à n+1 et l'ancienne clé est écrasée.
- Conteneur binaire `.afkm` (marqueur, époque, nombre de segments, racine
  Merkle, segments), vérifié avant tout déchiffrement.
- CLI : `init`, `encrypt`, `decrypt` et démo en mémoire. La clé racine
  (`keys\recipient`) et l'état du ratchet (`keys\sender`) sont dans deux
  dossiers distincts.
- Tests (aller-retour, altérations, mauvaise clé/nonce, ordre, troncature,
  fuzzing de 10 000 messages, CLI), couverture à 99 %.
- Intégration continue GitHub Actions (ruff, mypy strict, bandit, pytest)
  sur Ubuntu et Windows, Python 3.11 et 3.12.
- Documentation : README avec benchmark (100 Mo : ~0,65 s pour `encrypt`,
  ~0,59 s pour `decrypt`), LICENSE (MIT), CONTRIBUTING, SECURITY, CODEOWNERS.
