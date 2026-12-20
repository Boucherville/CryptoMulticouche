# Modèle de menace (brouillon)

> Hypothèses de travail à confirmer ou corriger. Elles décrivent l'usage visé :
> un émetteur chiffre des fichiers (sauvegarde, transfert) pour un destinataire
> qui détient son propre état de ratchet (les deux côtés partent de la même clé
> racine `root0`, puis divergent).

## Ce qu'AFKM protège

| Menace | Protection |
|---|---|
| Lecture d'un fichier `.afkm` au repos ou en transit | AES-256-GCM, clé distincte par segment (HKDF) |
| Modification d'un segment | Tag GCM ; racine Merkle de l'en-tête ; signature Ed25519 |
| Fichier fabriqué par un tiers, ou par le destinataire | Signature Ed25519 vérifiée avant tout (le destinataire n'a que la clé publique) |
| Réordonnancement ou troncature des segments | Index et nombre de segments dans l'AAD |
| Vol des fichiers de clés sur le disque (sans le mot de passe) | scrypt (N=2^17) + AES-256-GCM, paramètres authentifiés |
| Vol de l'état du destinataire **après** déchiffrement | La clé d'un fichier est détruite dès qu'il est déchiffré : les fichiers déjà déchiffrés restent illisibles |
| Rejeu d'un fichier déjà déchiffré | Refusé (clé détruite) |
| Faux numéro d'époque dans l'en-tête | Signé ; en plus, la clé candidate est calculée sans toucher à l'état, qui n'avance qu'après authentification ; écart limité à 1 000 |
| Vol de l'état de l'émetteur **après** l'envoi | Les fichiers des époques déjà passées restent illisibles : l'état ne contient que la clé de l'époque courante, et le ratchet est à sens unique |

## Ce qu'AFKM ne protège pas

- **Fichiers reçus mais pas encore déchiffrés** : leur clé est encore dans
  `recipient.json` (ainsi que celle des époques sautées, jusqu'à 1 000). Le vol de
  cet état les ouvre. Déchiffrer à réception réduit la fenêtre.
- **Déchiffrement unique** : un fichier ne se déchiffre qu'une fois. Perdre le
  résultat avant de l'avoir sauvegardé, c'est perdre le fichier. Un crash entre
  l'enregistrement de l'état et le renommage laisse le clair dans `*.dec.tmp`.
- **Destinataire malveillant ou compromis avant réception** : il détient les clés
  des époques futures et peut en dériver de nouvelles.
- **Ancre de confiance de la clé publique** : la signature ne vaut que si la clé
  publique de `recipient.json` est la bonne. Comparer l'empreinte affichée par `init`
  si les dossiers voyagent séparément. Rotation planifiée (`rotate-key`) et révocation par clé hors ligne (`revoke`).
- **Vol du dossier de l'émetteur** : il contient la clé de signature et la clé
  d'époque courante ; l'attaquant peut signer et chiffrer de nouveaux fichiers
  (pas lire les anciens).
- **Retour en arrière de l'émetteur** : restaurer une ancienne sauvegarde de
  `state.json` réutilise la clé d'une époque déjà passée (les nonces restent
  aléatoires, mais la garantie « une époque = un fichier » disparaît). Le
  destinataire refusera alors le deuxième fichier de cette époque, ce qui rend le
  problème visible.
- **Machine compromise pendant l'usage** : logiciel malveillant, lecture de la
  mémoire, enregistreur de frappe.
- **Mot de passe faible ou volé** : les clés au repos sont chiffrées (scrypt +
  AES-256-GCM), mais un mot de passe faible tombe à la force brute hors ligne,
  et l'usage de `AFKM_*_PASSWORD` expose le mot de passe aux autres processus.
- **Métadonnées** : taille, nombre de segments et numéro d'époque sont visibles.
- **Canaux auxiliaires** (temps d'exécution, cache) : non étudiés.

## Avant un usage réel

À faire, par ordre de priorité :

1. ~~Protéger les fichiers de clés par mot de passe~~ (fait : scrypt + AES-GCM).
2. ~~Traiter les gros fichiers en flux~~ (fait : un segment à la fois, deux passes
   à la lecture ; la source est lue sur disque, pas depuis un tube).
3. ~~Écriture atomique de l'état du ratchet~~ (fait : état écrit avant le fichier
   chiffré, remplacement atomique ; un crash peut sauter une époque, jamais la réutiliser).
4. ~~Ratchet côté destinataire~~ (fait : clé détruite après usage, clés sautées
   conservées, rejeu refusé).
5. ~~Signer l'origine~~ (fait : Ed25519, vérifiée avant tout déchiffrement).
   Rotation planifiée faite (l'ancienne clé signe la nouvelle). Révocation faite : clé indépendante hors ligne, nouvelle clé de signature et nouvelle racine.
   Rotation planifiée de la clé de révocation faite. Reste : vol ou perte de cette clé
   (aucun recours, refaire `init`).
6. Audit cryptographique indépendant.

En attendant, pour protéger de vraies données, préférer un outil éprouvé
comme [age](https://age-encryption.org).
