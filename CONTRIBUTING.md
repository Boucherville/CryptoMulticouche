# Contribuer à AFKM-256

Merci de l'intérêt porté au projet. AFKM est un **prototype de recherche** :
les relectures cryptographiques et les retours sur la conception sont
particulièrement bienvenus.

## Signaler un problème

- **Bug ou question** : ouvrir une issue avec la version de Python, l'OS,
  la commande lancée et la sortie complète.
- **Faille de sécurité** : ne pas la publier dans une issue. Utiliser
  l'onglet *Security* du dépôt (« Report a vulnerability ») pour un
  signalement privé.

## Mise en place

```powershell
git clone https://github.com/Boucherville/CryptoMulticouche
cd CryptoMulticouche
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt ruff bandit coverage mypy
pip install pre-commit && pre-commit install   # optionnel : lance les contrôles à chaque commit
```

Python 3.11+ est requis.

## Avant d'ouvrir une pull request

Le CI (Ubuntu et Windows, Python 3.11 et 3.12) exécute les mêmes commandes.
Elles doivent toutes passer :

```powershell
ruff check . --exclude .venv
mypy afkm --strict
bandit -c pyproject.toml -r afkm
coverage run -m pytest -v ; coverage report
```

## Règles

- **Tests** : tout changement de comportement s'accompagne de tests.
  Pour la cryptographie, couvrir aussi les cas d'échec (donnée modifiée,
  mauvaise clé, mauvais nonce, segments réordonnés ou tronqués).
- **Typage** : le code doit passer `mypy --strict`.
- **Primitives** : s'appuyer sur la bibliothèque `cryptography`. Pas de
  primitive maison, pas de nouvelle dépendance sans justification.
- **Nonces et clés** : toujours issus de `os.urandom` ou de HKDF ; ne
  jamais réutiliser un couple (clé, nonce).
- **Secrets** : ne jamais commiter de clés ni de dossier `keys/`.
- **Format** : toute modification du format `.afkm` doit incrémenter le
  marqueur de version dans `afkm/container.py` et être documentée dans le README.
- **Portée** : une pull request = un sujet, avec un message de commit clair.

## Licence

En contribuant, vous acceptez que votre code soit publié sous licence
[MIT](LICENSE).
