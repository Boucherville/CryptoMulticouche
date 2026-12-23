# Changelog

Format inspiré de [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).
Prototype de recherche, non audité.

## [0.7.8] - 2026-12-22

Durcissement issu d'une revue de code. Aucun changement de format.

### Corrigé

- `decrypt` : la deuxième passe (déchiffrement) revérifie l'en-tête et la racine de Merkle signés. Un fichier remplacé entre la vérification et le déchiffrement est refusé (« changed while decrypting ») au lieu de reposer sur AES-GCM seul.
- `init` écrit ses fichiers de clés en exclusif : un fichier apparu entre la vérification et l'écriture n'est ni écrasé ni supprimé par le rollback.
- Le fichier `.lock` est créé en 0600.
- Un `revocation_pub` vide ou invalide dans `recipient.json` est signalé comme corrompu, et non comme un état antérieur à la 0.5.0 (qui conseillerait de refaire `init`).

## [0.7.7] - 2026-12-22

Durcissement issu de revues de code, dont **un correctif de sécurité** (conteneur à 0 segment). Aucun changement de format.

### Corrigé

- **Sécurité** : un conteneur signé annonçant 0 segment est refusé. Il n'authentifiait aucune clé d'époque : qui détenait la clé de signature volée pouvait faire consommer au destinataire jusqu'à 1 000 clés d'époque par fichier, jusqu'à rendre illisibles des fichiers légitimes pas encore reçus.
- `decrypt` : un `.dec.tmp` qui n'a pas été créé par l'exécution (lien symbolique pendant, fichier apparu entre-temps) n'est plus jamais supprimé.
- Les fichiers de sortie de `rotate-key`, `revoke` et `rotate-revocation` : un `<sortie>.tmp` existant est refusé au lieu d'être supprimé.
- Le message « too far ahead » indique le recours (`revoke` / `accept-revocation`) ; limite et certificats orphelins documentés dans le README.
- Un coût scrypt non fini (`Infinity`, `1e999`) dans un fichier de clés donne l'erreur habituelle au lieu d'une trace Python.
- `decrypt` : après une interruption (Ctrl-C) pendant la sauvegarde de l'état, le `.dec.tmp` n'est conservé que si la clé n'est réellement plus sur disque ; sinon il est supprimé et un nouvel essai fonctionne.
- `decrypt` : si la publication échoue (disque plein, etc.) alors que la clé est détruite, le message indique que le texte clair est conservé dans le `.dec.tmp`.
- `init` crée les dossiers de clés en 0700 (POSIX).
- `encrypt` crée son fichier temporaire en `O_EXCL` (0600) et refuse, sans y toucher, un `<sortie>.tmp` déjà présent (fichier de l'utilisateur, reste d'un plantage ou lien symbolique préplacé : à supprimer à la main). Aucune époque n'est consommée dans ce cas.
- `accept-revocation` contrôle la taille du certificat avant de le lire.
- `rotate-key`, `revoke` et `rotate-revocation` : après une interruption pendant la sauvegarde de l'état, le certificat n'est supprimé que si l'ancien état est toujours sur disque ; s'il a été remplacé, le certificat est conservé (il est le seul moyen de migrer le destinataire).
- `verify` / `decrypt` : un nombre de segments signé supérieur à ce que contient le fichier donne « Truncated » plutôt qu'un diagnostic trompeur.
- `accept-rotation` et `accept-revocation-rotation` contrôlent la taille du fichier avant de le lire et refusent une rotation qui ne change pas la clé.

## [0.7.6] - 2026-12-21

Correctifs issus d'une revue de code. Aucun changement de format.

### Corrigé

- `decrypt` : la source est ouverte avant de créer le `.dec.tmp` ; une source absente ou verrouillée ne laisse plus de fichier temporaire vide (Windows) et l'erreur d'origine est affichée.
- `accept-revocation` : la clé révoquée et la clé de confiance sont affichées sous la même forme d'empreinte, donc comparables.
- `accept-revocation --force` sans fichier affiche l'usage au lieu d'un `IndexError`.

## [0.7.5] - 2026-12-21

Correctifs issus d'une revue de code. Aucun changement de format. **`rotate-revocation` exige maintenant le dossier de révocation en argument.**

### Corrigé

- Publication sans liens physiques (FAT/exFAT, partages réseau) : le fichier vide réservé est supprimé si le remplacement échoue ; un arrêt brutal entre les deux étapes peut en laisser un (à supprimer).
- `encrypt` : si la restauration de l'époque échoue aussi, l'erreur d'origine reste celle qui est affichée (avertissement sur stderr).
- `revoke` donne un message clair quand le compteur de génération (32 bits) est épuisé ; commentaire corrigé.
- Le verrou ne parle de « autre processus » que pour une vraie contention ; un système de fichiers sans verrous donne un message explicite.
- Un ancien `recipient.json` sans les champs attendus suggère de refaire `init`.

### Modifié

- `rotate-revocation REPERTOIRE_REVOCATION [SORTIE]` : plus de dossier par défaut (il pouvait viser un autre déploiement que celui d'`init`).

## [0.7.4] - 2026-12-21

Correctifs issus d'une revue de code. Aucun changement de format. **Les noms de sortie par défaut changent** (voir plus bas).

### Corrigé

- `decrypt` publie le clair sans jamais écraser un fichier apparu entre-temps (y compris un lien symbolique brisé) ; si c'est le cas, le clair reste dans `*.dec.tmp`.
- `encrypt` : une interruption pendant la publication du `.afkm` ne rend plus l'époque (elle est sautée, jamais réutilisée). Le retour en arrière n'a lieu que si la publication a échoué avec une erreur ordinaire.
- La publication sans écrasement replie sur la réservation exclusive du nom quand les liens physiques ne sont pas disponibles (FAT/exFAT, certains partages réseau).
- `encrypt` refuse d'enregistrer un état illisible quand le compteur d'époque (32 bits) arrive au bout : il demande une révocation.
- Message d'erreur du conteneur : le format (`AFKM1` non signé, ou pas AFKM) est reconnu avant de juger la taille.

### Modifié

- Noms par défaut horodatés (UTC) : `rotation-AAAAMMJJ-HHMMSS.afkmrot`, `revocation-AAAAMMJJ-HHMMSS.afkmrev`, `revocation-rotation-AAAAMMJJ-HHMMSS.afkmrot`. Une deuxième rotation ne bute plus sur le fichier de la première.

## [0.7.3] - 2026-12-21

Correctifs issus d'une revue de code. Aucun changement de format.

### Corrigé

- `decrypt` synchronise le clair sur disque (`fsync`) avant de détruire la clé, et un Ctrl-C ou un arrêt pendant l'enregistrement de l'état ne supprime plus le `.dec.tmp` (supprimé seulement si l'écriture de l'état échoue proprement, l'ancien état étant alors intact).
- `encrypt` ne rend plus l'époque si l'interruption arrive après la publication du `.afkm` (la clé de l'époque est alors utilisée) ; il synchronise le chiffré avant de le publier.
- La synchronisation du dossier parent après un renommage est « au mieux » : un système de fichiers qui la refuse ne fait plus passer une écriture réussie pour un échec (et ne déclenche plus la suppression du certificat).
- Les fichiers de sortie (`.afkm`, certificats de rotation et de révocation) sont publiés sans jamais en écraser un existant (`os.link` / `os.rename`), sans fenêtre entre le test et la publication.
- Un fichier de clés dont le contenu n'est pas du JSON est signalé comme invalide.
- Documentation : un arrêt brutal entre l'écriture d'un certificat et celle de l'état peut laisser un certificat orphelin ; le message « existe déjà » indique de le supprimer.

## [0.7.2] - 2026-12-20

Correctifs issus d'une revue de code. Aucun changement de format.

### Corrigé

- `decrypt` ne supprime plus un `.dec.tmp` existant : il peut contenir le seul exemplaire d'un clair dont la clé est déjà détruite (renommage final échoué). Il refuse de démarrer et demande de le récupérer ou de le supprimer. *(Régression de la 0.7.1.)*
- `init` prend les verrous des trois dossiers avant de tester l'existence des clés, et n'annule que les fichiers qu'il a lui-même créés. Le test d'existence a lieu avant les mots de passe (plus de six saisies pour rien).
- Un dossier de clés introuvable donne un message clair (`init` ?) au lieu d'une erreur sur `.lock`.
- `accept-revocation` refuse, avant de modifier quoi que ce soit, un certificat qui révoque une autre clé que celle approuvée, sauf avec `--force` (cas d'un attaquant qui a fait pivoter le destinataire vers sa clé, ou d'un certificat plus récent manquant).
- L'état de l'émetteur est validé au chargement (longueur de la clé, époque et génération entières dans `[0, 2^32)`).

## [0.7.1] - 2026-12-20

Correctifs issus d'une revue de code. Aucun changement de format.

### Corrigé

- `write_atomic` synchronise aussi le dossier parent (POSIX) : une coupure de courant ne peut plus ramener l'état de l'émetteur à une époque déjà utilisée.
- `init` est tout ou rien : si une écriture échoue, les fichiers déjà créés sont supprimés et `init` peut être relancé.
- `encrypt` refuse d'écraser un `.afkm` existant (avant de consommer une époque) ; `rotate-key`, `revoke` et `rotate-revocation` refusent d'écraser un fichier de sortie existant, et ne le suppriment donc plus en cas d'échec.
- `revoke` avec le même dossier pour l'émetteur et la révocation ne se bloque plus lui-même.
- `accept-revocation` avertit quand le certificat révoque une autre clé que celle approuvée.
- Entrée standard fermée (`EOFError`) ou Ctrl-C : message propre au lieu d'une trace.
- Un fichier de clés corrompu n'est plus présenté comme « version plus ancienne ».

## [0.7.0] - 2026-12-20

> **Rupture de compatibilité (révocation uniquement)** : les certificats de révocation des 0.5.0 et 0.6.0 (`AFKMV1`) ne sont plus acceptés ; en refaire avec `revoke`. Formats `.afkm` et fichiers de clés lisibles tels quels.

### Corrigé

- Révocation : un attaquant qui détient la clé de signature volée pouvait faire pivoter le destinataire vers sa propre clé puis empêcher la révocation légitime. Le certificat (`AFKMV2`) s'applique désormais quelle que soit la clé approuvée ; un compteur de génération, mémorisé des deux côtés, refuse tout rejeu.
- Si l'enregistrement de la nouvelle clé échoue, le certificat de rotation ou de révocation déjà écrit est supprimé.
- `revoke` verrouille le dossier de révocation pendant la lecture de la clé.
- `accept-revocation` indique combien de clés de l'ancienne chaîne sont abandonnées.
- `decrypt` crée le clair en `0600` et refuse d'écraser un fichier existant (avant de consommer la clé).
- Une commande mal orthographiée affiche l'usage au lieu de lancer la démo.
- Fichier de clés corrompu : message clair au lieu d'une erreur hexadécimale ; coût scrypt maximal accepté ramené à 2^18.

## [0.6.0] - 2026-12-20

### Ajouté

- Rotation de la clé de révocation : `rotate-revocation` (l'ancienne clé signe la nouvelle) et `accept-revocation-rotation` côté destinataire. Étiquettes distinctes de la rotation de la clé de signature : un fichier ne peut pas être rejoué de l'une à l'autre. Pas un recours en cas de vol de la clé de révocation.

## [0.5.0] - 2026-12-20

### Ajouté

- Révocation : `init` crée une clé de révocation indépendante (`keys/revocation/`, à garder hors ligne) dont le destinataire garde la clé publique. `revoke` émet un certificat signé par elle qui remplace la clé de signature et la racine du ratchet ; la nouvelle racine est chiffrée par un mot de passe de transfert. `accept-revocation` l'applique côté destinataire (les époques repartent à 0, rejeu refusé).
- `init` accepte un troisième argument `[DOSSIER_REVOCATION]` et demande un troisième mot de passe.

### Compatibilité

- Formats `.afkm` et fichiers de clés existants inchangés ; les clés créées avant cette version n'ont pas de clé de révocation (`init` à refaire pour en bénéficier).

## [0.4.0] - 2026-12-20

### Ajouté

- Rotation de la clé de signature : `rotate-key` (émetteur) produit un fichier `.afkmrot` signé par l'ancienne clé ; `accept-rotation` (destinataire) ne l'accepte que s'il est signé par la clé déjà approuvée. Pas une révocation : voir README.
- Le dossier destinataire est verrouillé pendant `decrypt` et `accept-rotation`.

## [0.3.1] - 2026-12-20

Correctifs issus d'une revue de code. Format `AFKM2` et fichiers de clés inchangés.

### Corrigé

- Deux `encrypt` simultanés sur le même dossier émetteur pouvaient réutiliser une époque : le dossier est maintenant verrouillé pendant l'opération.
- Un chiffrement qui échoue (disque plein, interruption) rend l'époque au lieu de la consommer. Un crash brutal peut toujours en sauter une ; le destinataire en tolère 1000.
- Les fichiers de clés sont écrits en `0600`, avec `fsync`, et le fichier temporaire est supprimé en cas d'échec.
- Un argument manquant affiche l'usage au lieu de lancer la démo ; les erreurs d'E/S donnent un message propre au lieu d'une trace.
- Un état destinataire contenant plus de `MAX_SKIPPED_KEYS` clés sautées est refusé.

## [0.3.0] - 2026-12-19

> **Rupture de compatibilité** : nouveau format de conteneur `AFKM2` (signé). Les
> fichiers `.afkm` de la 0.2.0 (`AFKM1`, non signés) sont refusés, et les fichiers de
> clés de la 0.2.0 ne sont plus lus. Recréer les clés avec `init` et rechiffrer.

### Ajouté
- **Signature Ed25519 de l'origine** : l'émetteur signe l'en-tête (époque, nombre de
  segments, racine Merkle) ; le destinataire ne garde que la clé publique, dans
  `recipient.json`. La signature est vérifiée avant toute lecture de segment ou
  dérivation de clé ; l'époque est donc authentifiée. `init` affiche l'empreinte de la
  clé publique.
- Commande `verify FICHIER [DOSSIER_DESTINATAIRE]` : signature et racine Merkle
  seulement, sans consommer de clé ni modifier l'état.

### Modifié
- Conteneur `AFKM2` : signature de 64 octets en fin de fichier. Les conteneurs
  `AFKM1` sont refusés (protection contre le retour à un format non signé).
- `state.json` contient désormais aussi la clé de signature ; `recipient.json` la clé
  publique.

### Corrigé
- Documentation : le surcoût du conteneur était annoncé à 3 438 octets pour 100 Mo ;
  il est de 3 246 octets (3 310 avec la signature en 0.3.0).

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
