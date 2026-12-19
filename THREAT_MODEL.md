# Modèle de menace (brouillon)

> Hypothèses de travail à confirmer ou corriger. Elles décrivent l'usage visé :
> un émetteur chiffre des fichiers (sauvegarde, transfert) pour un destinataire
> qui détient la clé racine `root0`.

## Ce qu'AFKM protège

| Menace | Protection |
|---|---|
| Lecture d'un fichier `.afkm` au repos ou en transit | AES-256-GCM, clé distincte par segment (HKDF) |
| Modification d'un segment | Tag GCM ; racine Merkle de l'en-tête |
| Réordonnancement ou troncature des segments | Index et nombre de segments dans l'AAD |
| Vol des fichiers de clés sur le disque (sans le mot de passe) | scrypt (N=2^17) + AES-256-GCM, paramètres authentifiés |
| Vol de l'état de l'émetteur **après** l'envoi | Les fichiers des époques déjà passées restent illisibles : l'état ne contient que la clé de l'époque courante, et le ratchet est à sens unique |

## Ce qu'AFKM ne protège pas

- **Vol de `root0` chez le destinataire** : tous les fichiers de toutes les
  époques s'ouvrent. Le ratchet ne protège que contre la compromission de
  l'émetteur, pas du destinataire.
- **Authenticité de l'origine** : la clé est symétrique. Le destinataire (ou
  quiconque détient `root0`) peut fabriquer un fichier valide « de la part » de
  l'émetteur. Pas de non-répudiation.
- **Rejeu et retour en arrière** : rien n'empêche de présenter un ancien
  fichier valide ou de restaurer un ancien état d'émetteur (la clé d'une époque
  passée serait alors réutilisée ; les nonces restent aléatoires, mais la
  garantie d'« une époque = un fichier » disparaît).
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
4. Décider du ratchet côté destinataire (confidentialité persistante réelle) ou
   assumer l'asymétrie ci-dessus.
5. Signer l'origine (Ed25519) si l'authenticité compte.
6. Audit cryptographique indépendant.

En attendant, pour protéger de vraies données, préférer un outil éprouvé
comme [age](https://age-encryption.org).
