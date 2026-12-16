## Description

<!-- Que change cette pull request, et pourquoi ? Une PR = un sujet. -->

## Type de changement

- [ ] Correction de bug
- [ ] Nouvelle fonctionnalité
- [ ] Changement cryptographique ou du format `.afkm`
- [ ] Documentation, CI ou outillage

## Liste de contrôle

- [ ] `ruff check .`, `mypy afkm --strict` et `bandit -c pyproject.toml -r afkm` passent
- [ ] `coverage run -m pytest` passe, avec des tests (y compris les cas d'échec) pour le comportement modifié
- [ ] Aucune clé, aucun dossier `keys/` ni donnée sensible n'est commité
- [ ] README et `CHANGELOG.md` mis à jour si nécessaire

## Si le changement touche la cryptographie ou le format `.afkm`

<!-- Sinon, supprimer cette section. -->

- [ ] Aucun couple (clé, nonce) ne peut être réutilisé
- [ ] Le marqueur de version de `afkm/container.py` est incrémenté si le format change
- [ ] Les modèles de menace ou limites concernés sont documentés
