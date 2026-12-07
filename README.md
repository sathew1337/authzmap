# authzmap

List every HTTP route in a Python web app together with the authorization that guards it.

`authzmap` reads source code with the `ast` module. It never imports or runs the code it scans, has no dependencies outside the standard library, and works on Flask, Flask-AppBuilder, FastAPI, Django (including Django REST framework and the `auth=` settings of Django Ninja) and Pyramid projects.

I wrote it because the first hours of every access-control review went into the same manual job: find all routes, then find out for each one what stops an anonymous or low-privileged caller. The tool does the listing so the reading can start at the routes that matter.

```console
$ authzmap tests/fixtures/flask_app
STATUS   METHOD    PATH                  HANDLER               EVIDENCE                               WHERE
-------  --------  --------------------  --------------------  -------------------------------------  ---------------
open     GET       /                     index                                                        app.py:12
open     GET       /api/v1/health        health                                                       app.py:53
open     OPTIONS   /rest/user/<login>    UserResource.options                                         resources.py:10
open     POST      /rest/user/<login>    UserResource.post                                            resources.py:19
inline   GET       /admin/users          admin_users           before_request:admin_only [.is_admin]  app.py:36
inline   GET       /notes/<int:note_id>  note                  .is_authenticated; abort(401/403)      app.py:23
guarded  POST      /api/v1/items         create_item           requires_capability('items:write')     app.py:42
guarded  DELETE    /api/v1/items/<id>    delete_item           owner_gate [abort(401/403)]            app.py:48
guarded  GET,POST  /profile              profile               login_required                         app.py:18
guarded  GET       /rest/user/<login>    UserResource.get      requires_authorization                 resources.py:16

10 routes: 4 open, 0 unresolved, 2 inline, 0 public, 4 guarded
```

## Install

```console
pip install git+https://github.com/sathew1337/authzmap
```

Python 3.9 or newer. Run it with a Python at least as new as the code you scan: a file the interpreter cannot parse is skipped, and the tool prints a warning naming it.

## What the statuses mean

| Status | Meaning |
|---|---|
| `open` | No guard was recognized on the route, on its router or blueprint, or in the handler body. |
| `unresolved` | The route exists, but its handler lives outside the scanned tree (a third-party view, an included URLconf from a dependency). |
| `inline` | No declarative guard, but code that runs for the route contains a deny check: the handler body, or a `before_request` hook. Read it to see whom it denies. |
| `public` | Explicitly marked as public (`AllowAny`, `NO_PERMISSION_REQUIRED`, `auth=None`, empty `permission_classes`). |
| `guarded` | A guard was recognized. The EVIDENCE column says which one. |

`open` does not mean vulnerable. A login endpoint is supposed to be open. The report is a reading list sorted so that the least protected routes come first. `guarded` does not mean correct either: the tool sees that a check exists, not whether it checks the right thing.

## What counts as a guard

- **Names.** Decorators, dependencies, mixins and permission classes whose names look like authorization: `login_required`, `jwt_required`, `requires_capabilities`, `get_current_user`, `IsAuthenticated`, `LoginRequiredMixin` and so on. Tune this with `--guard NAME`, `--not-guard NAME`, `--public NAME` or replace the pattern with `--guard-regex`.
- **Definitions.** A decorator or dependency with a neutral name is followed to its definition. If its body raises 401/403 or calls a permission check, it counts. In the example above `owner_gate` is recognized this way.
- **FastAPI dependencies.** `Depends` and `Security` in parameters, in `Annotated[...]` aliases, in `dependencies=[...]` on the route, on `APIRouter(...)` and on `include_router(...)`. Dependencies of dependencies are followed, so `Depends(get_item)` counts when `get_item` itself depends on `get_current_user`. Two class patterns are followed as well: a class attribute such as `user = Depends(get_current_user)` on a class-based view (and on its base classes), and a subclass of `APIRouter` that passes `dependencies=[...]` to `super().__init__`.
- **Optional authentication.** A dependency like `try_get_current_user`, `get_current_user_optional` or `jwt_optional` lets anonymous callers through, so it is never counted as a guard. The route gets a note `optional auth: <name>`. A name given with `--guard` wins over this rule.
- **Django.** Decorators on views, wrappers in the URLconf (`login_required(view)`), mixins and `permission_required` on class-based views, `method_decorator`, DRF `permission_classes` on views and viewsets, `DEFAULT_PERMISSION_CLASSES` in settings, `LoginRequiredMiddleware`.
- **DRF viewsets.** A viewset registered on a router is expanded into its list route, its detail route and one route for every `@action`. An action that sets its own `permission_classes` is reported with those, because in DRF they replace the permissions of the class. `@action(detail=False, permission_classes=[AllowAny])` on a viewset that requires login is reported as `public`.
- **One method at a time.** In a class-based view a guard on one method covers that method only. If `get` is decorated with `login_required` and `post` is not, the report has a `guarded` GET and an `open` POST for the same path.
- **Pyramid.** `permission=` in `view_config`, `view_defaults` and `add_view`, plus `set_default_permission`.
- **Flask-AppBuilder.** Methods decorated with `@expose(...)` on `BaseView` and `BaseApi` classes, with `@has_access`, `@has_access_api` and `@protect()` as guards. The path starts with `route_base` when the class sets it, with `/api/<version>/<resource_name>` for API classes, and with `/<classname>` otherwise, the same defaults Flask-AppBuilder uses.
- **Prefixes.** Blueprint `url_prefix`, `register_blueprint(..., url_prefix=)`, `APIRouter(prefix=)`, nested `include_router`, Django `include()` and DRF routers are joined into the full path. A prefix that is not a string literal is shown as a placeholder such as `/{settings.API_V1_STR}/users`, in Django URLconfs too.
- **Imports.** Names are followed through `import`, `from x import y` and `from x import *` (which takes the names in `__all__`, or every public name when the module has no `__all__`).

`before_request` hooks are reported as `inline`, never as `guarded`. A hook that rejects some requests (a disabled account, a bad token) often lets anonymous requests through, and the two cases look the same to a static reader.

## Settings in pyproject.toml

Names that are specific to a project can be kept in `pyproject.toml`, so they are not repeated on every command line and in every workflow:

```toml
[tool.authzmap]
guard = ["tenant_gate", "require_plan"]   # names to treat as guards
not-guard = ["authored_by"]               # names that only sound like guards
public = ["open_endpoint"]                # explicit public markers
exclude = ["scripts", "vendored"]         # directory names to skip
include-tests = false
# guard-regex = "..."                     # replaces the built-in name pattern
```

`authzmap` uses the nearest `pyproject.toml` that has this table, looking from the scanned path upwards and stopping at the repository root. The lists are added to the options given on the command line, and `--guard-regex` on the command line wins over the one in the file. When settings are used, the tool prints which file they came from. `--config FILE` names a file explicitly and `--no-config` ignores all of them.

An unknown key or a value of the wrong type stops the run. Reading the table needs Python 3.11 or newer, or the `tomli` package on older versions. On an older Python without `tomli` a file that has the table is an error and is not skipped silently.

The table changes what counts as a guard, so a change to it deserves the same review as a change to the baseline. A pull request that adds a name to `guard` can turn its own `open` route into a `guarded` one.

## Use in CI

The useful question in a pull request is "did this change add a route nobody protected?". Save a report once and compare against it:

```console
authzmap src -f json -o authz-baseline.json          # commit this file
authzmap src --baseline authz-baseline.json --fail-on open
```

With `--baseline` the report contains only routes that are new or less protected than before, and `--fail-on open` turns that into a failing check. Intentionally open routes stay in the baseline, so they are reviewed once and not on every run.

The baseline matches routes by method, path and handler. Version 0.3.0 reports DRF viewsets and generic views with their real methods and paths (`GET,POST /api/users/` and `DELETE,GET,PATCH,PUT /api/users/<pk>/` where 0.2 had `ANY /api/users/`), so a baseline saved with 0.2 has to be saved again after the upgrade. The same goes for 0.4.0 when the baseline has Django paths with `<dynamic>` in them, because those are now shown as placeholders.

For GitHub code scanning:

```console
authzmap src -f sarif -o authzmap.sarif
```

File paths in the SARIF report are relative to the directory the command is run from, so run it from the repository root.

## pre-commit

```yaml
repos:
  - repo: https://github.com/sathew1337/authzmap
    rev: v0.4.0
    hooks:
      - id: authzmap
        args: [--baseline, authz-baseline.json, --fail-on, open]
```

The hook scans the whole repository on every commit that touches a Python file, because a route and its guard often live in different files. Without `args` it only prints the table. Add a path to `args` to scan a subdirectory, for example `[src, --fail-on, open]`. When no path is given, `authzmap` scans the current directory.

## GitHub Action

The repository is also an action. It needs no setup step and installs nothing: the scanner is standard-library Python and runs on the interpreter the runner already has.

```yaml
name: authz
on: pull_request
permissions:
  contents: read
jobs:
  routes:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: sathew1337/authzmap@v0.4.0
        with:
          path: src
          baseline: authz-baseline.json
          fail-on: open
```

With a baseline the step fails only when the pull request adds a route with no recognized guard, or weakens an existing one. Each such route gets an annotation on the line where it is defined, and the job summary shows the table. Without `fail-on` the step only reports. Settings from `pyproject.toml` apply here as well, and the job summary names the file they came from.

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Source tree or single file to scan. |
| `baseline` | | JSON report committed to the repository. Only routes that are new or less protected are reported. |
| `fail-on` | | Statuses that fail the step, for example `open` or `open,unresolved`. |
| `sarif-file` | | Write a SARIF report to this file. It always contains every open and unresolved route, because code scanning does its own comparison between runs. |
| `args` | | Extra options from the command line, for example `--guard my_check --exclude migrations`. |
| `summary` | `true` | Set to `false` to skip the job summary. |
| `python` | `python3` | Interpreter to use. Run `actions/setup-python` first if the code needs newer syntax than the runner's Python. |

Outputs: `routes` (all routes found), `reported` (routes in the report), `open` (reported routes with that status) and `failed` (`true` or `false`).

To send the findings to code scanning, add the upload step and the permission it needs:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
  - uses: sathew1337/authzmap@v0.4.0
    with:
      path: src
      sarif-file: authzmap.sarif
  - uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: authzmap.sarif
```

The action is safe to run on pull requests from forks. It starts Python in isolated mode, so a module planted in the pull request cannot be imported in place of the standard library, and route paths and names taken from the scanned code are escaped before they reach the log or the summary.

Other formats: `-f md` for a table to paste into a review, `-f json` for scripts. `--only open,inline` filters by status.

As a library:

```python
from authzmap import scan

for route in scan("path/to/project"):
    print(route.status, route.methods, route.path, route.guards)
```

## Limits

This is name matching and syntax reading. It is wrong in predictable ways:

- Routes registered dynamically (in a loop, from configuration, through a custom registry class) are not seen. A project that wraps its framework in its own routing layer will show few or no routes. In NetBox, for example, the URLs that come from its model registry (`include(get_model_urls(...))`) are reported as `unresolved`.
- Guards applied by middleware, by a reverse proxy, or by a base class from a third-party package are not seen.
- A guard with a name the pattern does not know and a body the tool cannot follow is missed, and the route shows as `open`. A helper whose name merely sounds like authorization is a false `guarded`. Use `--guard` and `--not-guard` to correct both.
- A DRF viewset whose actions come from a base class outside the scanned tree is shown as a single route with a note. Routers from other packages (nested routers, for example) are not expanded.
- The routes that Flask-AppBuilder's `ModelRestApi` and `ModelView` generate without an `@expose` in the project (the default list, show, add, edit and delete endpoints) are not listed. Only methods with their own `@expose` are.
- Object-level checks (may this user read this particular record) are out of scope. The tool answers "is there a gate on this route", which is where a review starts, not where it ends.

## Checked against real code

- [mwdb-core](https://github.com/CERT-Polska/mwdb-core) at `bb8169e`: all 115 routes found (113 resource methods and 2 static routes, counted separately with grep). 100 are `guarded`. The 15 `inline` ones are the endpoints that work without a session by design: login, registration, password recovery, token-based downloads, ping, server info and the OpenID Connect endpoints.
- [full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) at `a79cf1c`: 23 routes, 17 `guarded` through dependencies (most of them `Annotated` aliases), 5 `open` (login, signup, password recovery, health check and the local-only private router), 1 `inline`. This project uses Python 3.14 syntax, so it needs Python 3.14 to scan.
- [paperless-ngx](https://github.com/paperless-ngx/paperless-ngx) at `1d0211b`: 129 routes, 86 of them `guarded`. All 29 `@action` methods are listed (counted separately with `ast`), and the 6 that set their own `permission_classes` are reported with them.
- [wger](https://github.com/wger-project/wger) at `1aab357`: 279 routes, 221 of them `guarded`. All 15 `@action` methods are listed, two of them twice because two viewsets inherit them.
- [NetBox](https://github.com/netbox-community/netbox) at `40e32b6`: 670 routes, 364 `guarded` and 4 `open` (login, logout, the OAuth start page and the media failure page). Some of its views and mixins are re-exported with `from ... import *`, which 0.4.0 follows. The 274 routes from the model registry are `unresolved`, see Limits.
- [Mealie](https://github.com/mealie-recipes/mealie) at `6f17589`: 294 routes, 251 `guarded`. The guards sit on class attributes of class-based views and on `APIRouter` subclasses. The 38 `open` routes are the public parts of the app (explore pages, media, login, password reset, shared recipe links, the calendar feed) and two validators that use `try_get_current_user`. Needs Python 3.14 to scan.
- [Superset](https://github.com/apache/superset) at `0966aa6`: 375 routes, 370 of them Flask-AppBuilder `@expose` methods (the same number as the decorators counted separately with `ast`). 353 are `guarded`, mostly by `@protect()` and `@has_access`. The 18 `open` ones are health checks, login and registration pages, language packs, the PWA manifest and a few endpoints that need reading by hand.

## Development

```console
python -m unittest discover -s tests
```

The tests run the scanner over small fixture apps in `tests/fixtures`, one per framework. A new framework feature should come with a route in a fixture and an assertion for its status.

Issues and pull requests are welcome, especially fixture apps that show a pattern the scanner gets wrong.

## License

MIT
