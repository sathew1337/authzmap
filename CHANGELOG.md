# Changelog

## 0.4.1

- Published on PyPI: `pip install authzmap`. Each GitHub release is uploaded by a workflow with trusted publishing, so no token is stored in the repository.
- License metadata in the SPDX form. The scanner itself is the same as in 0.4.0.

## 0.4.0

- pre-commit hook (`.pre-commit-hooks.yaml`). The path argument is now optional and defaults to the current directory.
- Flask-AppBuilder: methods with `@expose(...)` on views and APIs, with the path built from `route_base`, `version` and `resource_name`. `has_access` and `has_access_api` count as guards.
- FastAPI: dependencies set as class attributes of class-based views, and `dependencies=[...]` passed to `super().__init__` in an `APIRouter` subclass.
- Optional authentication (`try_get_current_user`, `get_current_user_optional`, `jwt_optional` and similar names) is no longer counted as a guard. Such routes get a note.
- `from x import *` is followed, so views and mixins re-exported through a package `__init__` are found.
- A Django URL piece that is not a string literal is shown as a placeholder (`/{settings.BASE_PATH}login/`) instead of `<dynamic>`.

Upgrading: routes whose path had `<dynamic>` in it now have a placeholder, and routes reached through a star import may have new methods, so their baseline entries change. Save the baseline again after the upgrade.

## 0.3.0

- DRF viewsets on a router are expanded into a list route, a detail route and one route per `@action`. An action with its own `permission_classes` is reported with those and no longer hides behind the permissions of the class.
- In class-based views a guard or a deny check on one method covers that method only. A class with a guarded `get` and an unguarded `post` gets two routes.
- DRF generic views (`ListCreateAPIView` and the others) list the methods they inherit.
- `ViewSet.as_view({"get": "list"})` reports the mapped methods.
- `include([...])` with unpacked router URLs (`*router.urls`) inside the list is followed. Before, the whole list was reported as one unresolved route.
- Settings can be kept in the `[tool.authzmap]` table of `pyproject.toml`. New options `--config FILE` and `--no-config`.

Upgrading: route keys of DRF viewsets and generic views changed (real methods, separate detail routes), so a baseline saved with 0.2 has to be saved again.

## 0.2.1

- Shorter action description, as the GitHub Marketplace requires.

## 0.2.0

- GitHub Action (`action.yml`) with annotations, a job summary and an optional SARIF file.
- Text taken from the scanned code is escaped in every report format.

## 0.1.0

- First version: Flask, FastAPI, Django, Django REST framework, Django Ninja and Pyramid.
