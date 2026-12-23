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
| Ratchet (des deux côtés) | Chaque fichier est chiffré à une *époque* n ; l'émetteur et le destinataire font avancer leur clé à sens unique (HKDF) et **détruisent** les clés utilisées | `afkm/ratchet.py` |
| Fichiers de clés | `state.json` (émetteur) et `recipient.json` (destinataire) chiffrés par mot de passe (scrypt + AES-256-GCM), écriture atomique | `afkm/keystore.py` |
| Signature Ed25519 | L'émetteur signe l'en-tête (époque, nb de segments, racine Merkle, donc tout le chiffré) ; le destinataire ne détient que la clé publique : il ne peut pas fabriquer de fichier valide | `afkm/container.py` |
| Conteneur `.afkm` (v2) | En-tête (magic, époque, nb de segments, racine Merkle) + segments + signature ; la signature puis la racine sont vérifiées avant tout déchiffrement | `afkm/container.py` |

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
python afkm\main.py init                       # crée keys\sender\state.json et keys\recipient\recipient.json
python afkm\main.py encrypt data\sample.txt    # écrit data\sample.txt.afkm
python afkm\main.py verify data\sample.txt.afkm    # signature + Merkle seulement, sans rien consommer
python afkm\main.py decrypt data\sample.txt.afkm   # écrit data\sample.txt.dec (UNE SEULE fois par fichier)
python afkm\main.py rotate-key                      # nouvelle clé de signature + keys\sender\rotation-DATE.afkmrot
python afkm\main.py accept-rotation rotation.afkmrot   # côté destinataire : fait confiance à la nouvelle clé
python afkm\main.py revoke                          # compromission : certificat signé par la clé de révocation (hors ligne)
python afkm\main.py accept-revocation keys\revocation\revocation-DATE.afkmrev   # côté destinataire
python afkm\main.py rotate-revocation keys\revocation   # change la clé de révocation (l'ancienne signe la nouvelle)
python afkm\main.py accept-revocation-rotation keys\revocation\revocation-rotation-DATE.afkmrot   # côté destinataire
```

**Mots de passe** : `state.json` et `recipient.json` sont chiffrés (scrypt, N=2^17,
puis AES-256-GCM). Chaque rôle a son propre mot de passe, demandé à la saisie
(`init` le demande deux fois). Pour les scripts, les variables d'environnement
`AFKM_SENDER_PASSWORD` et `AFKM_RECIPIENT_PASSWORD` le remplacent ; attention,
une variable d'environnement est lisible par les autres processus de la session.
Un mauvais mot de passe ne modifie rien. Les fichiers de clés des versions
précédentes (en clair, ou `root.key`) doivent être recréés avec `init`.

Chaque commande accepte un dossier en dernier argument :
`init [DOSSIER_EMETTEUR] [DOSSIER_DESTINATAIRE]`, `encrypt FICHIER [DOSSIER_EMETTEUR]`,
`decrypt FICHIER [DOSSIER_DESTINATAIRE]`. Par défaut : `keys\sender` et
`keys\recipient` (ignorés par git).

**Signature** : `init` génère une paire Ed25519. La clé privée reste dans
`sender\state.json` ; la clé publique est enregistrée dans `recipient\recipient.json`
et son empreinte (SHA-256, 32 premiers caractères hexadécimaux) est affichée.
`encrypt` signe chaque fichier. `decrypt` et `verify` contrôlent la signature
**avant** de lire un seul segment ou de dériver une clé : un fichier fabriqué par
quelqu'un d'autre (y compris par le destinataire, qui connaît les clés d'époque mais
pas la clé de signature) est refusé, et l'époque de l'en-tête est authentifiée. Les
fichiers `AFKM1` (non signés) sont refusés pour empêcher un retour à l'ancien format.

**Fonctionnement du ratchet** : `init` génère `root0`, la clé de l'époque 0, et
chaque côté n'en garde que son propre état (`sender\state.json`,
`recipient\recipient.json`). Après `init`, ces deux dossiers sont destinés à des
machines différentes.

- **Émetteur** : chaque `encrypt` chiffre sous la clé de l'époque n, écrit n dans
  le conteneur, avance l'état à n+1 et détruit la clé n.
- **Destinataire** : il garde la clé de la prochaine époque attendue, plus les clés
  des époques sautées (fichiers reçus dans le désordre, au plus 1 000). `decrypt`
  authentifie le fichier, puis **détruit** la clé de son époque. Conséquences :
  - un fichier **ne peut être déchiffré qu'une fois** : conservez le résultat
    `.dec`, la clé n'existe plus ensuite (le rejeu est refusé) ;
  - le vol de `recipient.json` n'ouvre pas les fichiers déjà déchiffrés ; il
    ouvre ceux qui ne le sont pas encore (et les époques sautées) ;
  - l'ordre est libre : déchiffrer l'époque 5 avant la 2 garde la clé de la 2 ;
  - un écart de plus de 1 000 époques est refusé (le numéro d'époque de l'en-tête
    n'est pas authentifié avant le déchiffrement : il ne doit pas pouvoir brûler vos clés).
- **Ordre des écritures au déchiffrement** : le clair est écrit dans `FICHIER.dec.tmp`,
  l'état (clé détruite) est enregistré, puis le fichier est renommé. Si le renommage
  échoue après coup, le clair reste dans `FICHIER.dec.tmp` : renommez-le à la main.

La racine Merkle est vérifiée en une première passe (sans clé), puis le
déchiffrement se fait segment par segment. Un fichier chiffré à l'époque n ne
s'ouvre pas avec la clé d'une autre époque.

Sortie de la démo :

```text
Generating root key...
Encrypting segments...
Building Merkle tree...
Epochs: 0 -> 1 (sender now at 2)
Forged signature rejected.
Recipient decrypted both (next epoch 2, keys kept: 0).
Replay rejected: epoch 0 key destroyed.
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
- Le conteneur `.afkm` pèse 3 310 octets de plus que l'original (46 octets
  d'en-tête, 32 octets par segment de 1 Mo, 64 octets de signature). Le fichier
  déchiffré est identique à l'original (`cmp`). La vérification seule (`verify`)
  d'un fichier de 100 Mo prend ~0,8 s.

```powershell
$env:AFKM_SENDER_PASSWORD="..."; $env:AFKM_RECIPIENT_PASSWORD="..."
python afkm\main.py init keys\s keys\r
Measure-Command { python afkm\main.py encrypt data\bigfile.bin keys\s }
Measure-Command { python afkm\main.py decrypt data\bigfile.bin.afkm keys\r }
```

## Limites connues

- **Déchiffrement unique** : la clé d'un fichier est détruite après usage ; perdre
  le `.dec` avant de l'avoir sauvegardé, c'est perdre le fichier. Détails et autres
  limites : [THREAT_MODEL.md](THREAT_MODEL.md).
- Au-delà de 1 000 clés d'époques sautées, les plus anciennes sont détruites. Un
  destinataire qui rate plus de 1 000 fichiers consécutifs ne peut plus rien déchiffrer
  (« too far ahead ») : le seul recours est `revoke` côté émetteur puis `accept-revocation`
  côté destinataire, qui repartent d'une nouvelle chaîne.
- Un arrêt brutal pendant `rotate-key`, `revoke` ou `rotate-revocation` peut laisser un
  certificat orphelin (`rotation-*.afkmrot`, `revocation-*.afkmrev`) dont la clé n'a pas été
  enregistrée : le supprimer, ne jamais le transmettre. Un nouvel essai avec le nom par
  défaut ne le détecte pas.
- `init` crée les deux dossiers côte à côte ; il faut ensuite déplacer
  `keys\recipient` vers le destinataire (et le supprimer de la machine de
  l'émetteur). Un mot de passe faible reste attaquable par force brute si le
  fichier de clé est volé.
- L'écrasement de l'ancienne clé est un simple réécriture de fichier, sans
  effacement sécurisé du support.
- Le décalage d'époque suppose que les deux côtés restent synchronisés ;
  retrouver l'époque n coûte n dérivations HKDF.
- **La clé publique de l'émetteur est l'ancre de confiance** : elle est stockée dans
  `recipient.json` (protégé par mot de passe) et son empreinte est affichée par `init`.
  `rotate-key` / `accept-rotation` permettent une rotation **planifiée** : l'ancienne
  clé signe la nouvelle, le destinataire n'accepte que si la signature correspond à la
  clé qu'il connaît déjà. Après acceptation, les fichiers signés par l'ancienne clé sont
  refusés : déchiffrer ce qui est en transit avant d'accepter. Ce n'est **pas** une
  révocation : qui vole le dossier de l'émetteur peut signer de nouveaux fichiers, et
  même une rotation vers sa propre clé.
- **Révocation** : `init` crée aussi une clé de révocation indépendante, dans
  `keys/revocation/` (mot de passe propre, `AFKM_REVOCATION_PASSWORD`). **Il faut la
  déplacer hors ligne** (clé USB, coffre) : si elle reste à côté de `state.json`, un
  voleur du dossier peut la détourner. Le destinataire n'en garde que la clé publique.
  `revoke` produit un certificat signé par cette clé qui remplace la clé de signature
  **et** repart d'une nouvelle racine de ratchet (le vol d'une clé d'époque permet de
  dériver toutes les suivantes). La nouvelle racine voyage chiffrée par un mot de passe
  de transfert (`AFKM_TRANSFER_PASSWORD`) à communiquer par **un autre canal**.
  Un compteur de génération (côté émetteur et destinataire) empêche de rejouer un
  ancien certificat, et le certificat s'applique quelle que soit la clé de signature
  approuvée à ce moment (un voleur qui a fait pivoter le destinataire vers sa propre
  clé ne bloque donc pas la révocation). `accept-revocation` l'applique (il refuse un certificat qui révoque une autre clé que celle
  approuvée, sauf avec `--force` : cas d'un voleur qui a fait pivoter le destinataire vers sa clé) ; les époques repartent à 0, les fichiers de l'ancienne
  chaîne ne sont plus acceptés (déchiffrer d'abord ce qui est en transit). La clé de
  révocation elle-même peut être changée de façon planifiée (`rotate-revocation` /
  `accept-revocation-rotation`, l'ancienne signe la nouvelle, avec des étiquettes
  distinctes de la rotation de la clé de signature). Si elle est volée ou perdue, il n'y
  a pas de recours : refaire `init`.
  Les clés créées avant la 0.5.0 n'ont pas de clé de révocation (recréer avec `init`).
- La sécurité réelle repose sur AES-256-GCM, HKDF-SHA256 et le générateur
  aléatoire du système. L'architecture de dérivation et de ratchet relève
  de la recherche, pas d'une preuve de sécurité.

## Pistes pour la v2

ML-KEM-1024, BLAKE3, compression, multi-threading,
clés publiques à usage unique.

## Licence

[MIT](LICENSE). Fourni sans aucune garantie : voir l'avertissement en tête de ce fichier.

Contributions : voir [CONTRIBUTING.md](CONTRIBUTING.md).
Sécurité : voir [SECURITY.md](SECURITY.md).
Historique : voir [CHANGELOG.md](CHANGELOG.md).
