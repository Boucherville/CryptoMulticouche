# Politique de sécurité

AFKM-256 est un **prototype de recherche**, non audité. Il ne doit pas
protéger de données critiques. Voir l'avertissement du [README](README.md).

## Versions concernées

Seule la dernière version de la branche `main` est maintenue.

## Signaler une vulnérabilité

Merci de **ne pas ouvrir d'issue publique**. Utiliser le signalement privé :
onglet **Security** du dépôt → **Report a vulnerability**
(https://github.com/Boucherville/CryptoMulticouche/security/advisories/new).

Merci d'indiquer :

- la version ou le commit concerné ;
- une description du problème et de son impact ;
- les étapes ou un exemple minimal pour le reproduire.

C'est un projet personnel : le délai de réponse n'est pas garanti, mais
chaque signalement sera lu. Une fois le problème corrigé, il pourra être
publié avec mention du rapporteur, sauf demande contraire.

## Périmètre

Sont pertinents : erreurs dans l'usage d'AES-GCM, HKDF ou des nonces,
contournement de l'authentification des segments ou de la racine Merkle,
faiblesses du ratchet ou du format `.afkm`, fuite de clé.

Hors périmètre, car déjà documentés dans la section « Limites connues »
du README et dans `THREAT_MODEL.md` : mot de passe faible (force brute hors ligne
sur un fichier de clés volé), absence d'effacement sécurisé, absence de recours si la clé de
révocation est elle-même volée ou perdue (rotation planifiée et révocation existent), métadonnées visibles (taille, nombre de
segments, époque), déchiffrement unique.
