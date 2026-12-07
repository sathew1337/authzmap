# Changelog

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
