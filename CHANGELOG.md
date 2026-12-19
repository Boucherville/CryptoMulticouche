# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).
Prototype de recherche, non audité.

## [0.2.0] - 2026-12-19

> **Rupture de compatibilité** : les fichiers de clés de la 0.1.0 (en clair) ne
> sont plus lus et les fichiers `.afkm` chiffrés avec eux ne peuvent plus être
> déchiffrés. Recréer les clés avec `init`. Le format `.afkm` lui-même n'a pas changé.

### Ajouté
- **Clés protégées par mot de passe** : `state.json` (émetteur) et
  `recipient.json` (destinataire) sont chiffrés par scrypt (N=2^17) puis
  AES-256-GCM, avec paramètres authentifiés et écriture atomique. Mots de passe
  saisis à l'invite ou via `AFKM_SENDER_PASSWORD` / `AFKM_RECIPIENT_PASSWORD`.
- **Ratchet côté destinataire** (`RecipientState`) : la clé d'un fichier est
  détruite après son déchiffrement (confidentialité persistante contre le vol de
  l'état du destinataire, rejeu refusé). Les fichiers peuvent arriver dans le
  désordre (clés sautées conservées, 1 000 au plus) ; écart d'époque limité à 1 000,
  et un numéro d'époque forgé ne fait pas avancer l'état.
- **Traitement en flux** (`write_stream`, `decrypt_stream`) : mémoire
  indépendante de la taille du fichier (100 Mo : ~424 Mo -> ~151 Mo, dont 128 Mo
  de scrypt).
- Sorties écrites dans un fichier temporaire puis renommées : un échec
  d'authentification ne laisse aucun fichier partiel. Le clair n'est publié
  qu'après l'enregistrement de l'état ; si le renommage échoue, il reste dans
  `*.dec.tmp`.
- Longueur de segment bornée (64 Mo) à la lecture d'un conteneur non fiable.
- `THREAT_MODEL.md` (brouillon), `SECURITY.md`, `CONTRIBUTING.md`.

### Modifié
- **Un fichier ne se déchiffre qu'une fois** (la clé est détruite) : conserver le
  résultat `.dec`.
- Le destinataire ne conserve plus `root0` : `recipient\root.key` est remplacé par
  `recipient\recipient.json`.
- `encrypt` enregistre l'état du ratchet avant d'écrire le fichier chiffré : un
  crash peut sauter une époque, jamais en réutiliser une.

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
