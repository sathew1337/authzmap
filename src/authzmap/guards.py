"""Decide whether a name looks like an authorization guard, and find deny logic in a body."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import List, Optional, Set

from .index import dotted, last

DEFAULT_GUARD_RE = (
    r"(?i)("
    r"log(ged)?_?in|auth(?!or(s|ed|ing)?(?![a-z]))|permission|(?<![a-z])perms?(?![a-z])"
    r"|(?<![a-z])roles?(?![a-z])|requires?_|required|jwt|token|admin|staff|superuser"
    r"|protect|secur|(?<![a-z])scopes?(?![a-z])|(?<![a-z])acl(?![a-z])|capabilit|privilege"
    r"|verif(y|ied)|current_?user|api_?key|bearer|credentials|passes_?test|session_?user"
    r"|(?<![a-z])has_access"
    r")"
)
DEFAULT_IGNORE_RE = (
    r"(?i)(csrf|rate_?limit|throttle|cache|cors|require_(http_methods|get|post|safe)"
    r"|required_(params|fields|args)|validate_?(json|schema|body)|request_?form)"
)
#: authentication that lets anonymous callers through (it returns None for them)
OPTIONAL_AUTH_RE = r"(?i)((^|[._])(try|maybe)_|optional|or_?none|(^|[._])allow_anonymous_)"
DEFAULT_PUBLIC = frozenset(
    {
        "allowany", "no_permission_required", "allow_anonymous", "allowanonymous",
        "login_not_required", "public", "public_endpoint", "permit_all", "no_auth",
        "skip_auth", "anonymous_allowed", "unauthenticated",
    }
)

_DENY_NAME = re.compile(
    r"(?i)(forbidden|unauthori[sz]ed|permissiondenied|notauthenticated|accessdenied"
    r"|authenticationfailed|notauthori[sz]ed|invalidcredentials)"
)
_CHECK_ATTRS = frozenset(
    {
        "is_authenticated", "is_anonymous", "is_admin", "is_staff", "is_superuser",
        "has_perm", "has_perms", "has_permission", "has_role", "check_permission",
        "check_permissions", "check_object_permissions", "has_capability", "has_rights",
        "has_access", "can_access",
    }
)
_CHECK_CALL = re.compile(
    r"(?i)^(require|check|verify|ensure|assert|validate|enforce|authori[sz]e|authenticate)"
    r"_?.*(auth|perm|role|admin|access|owner|login|user|scope|capabilit|token)"
)
_DENY_CODES = (401, 403)
_DENY_WORDS = ("401", "403", "FORBIDDEN", "UNAUTHORIZED")


@dataclass
class GuardConfig:
    guard_re: "re.Pattern[str]" = field(default_factory=lambda: re.compile(DEFAULT_GUARD_RE))
    ignore_re: "re.Pattern[str]" = field(default_factory=lambda: re.compile(DEFAULT_IGNORE_RE))
    public: Set[str] = field(default_factory=lambda: set(DEFAULT_PUBLIC))
    extra_guards: Set[str] = field(default_factory=set)
    not_guards: Set[str] = field(default_factory=set)
    optional_re: "re.Pattern[str]" = field(default_factory=lambda: re.compile(OPTIONAL_AUTH_RE))

    def is_optional(self, name: str) -> bool:
        """A name such as try_get_current_user: authentication that lets anonymous callers in."""
        tail = last(name).lower()
        return bool(name) and tail not in self.extra_guards and tail not in self.public \
            and bool(self.optional_re.search(last(name)))

    def classify(self, name: str) -> Optional[str]:
        """Return "guard", "public" or None for a dotted name."""
        if not name:
            return None
        tail = last(name).lower()
        if tail in self.public:
            return "public"
        if tail in self.not_guards:
            return None
        if tail in self.extra_guards:
            return "guard"
        if self.ignore_re.search(name) or self.is_optional(name):
            return None
        if self.guard_re.search(name):
            return "guard"
        return None


def _is_deny_value(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and node.value in _DENY_CODES \
            and not isinstance(node.value, bool):
        return True
    if isinstance(node, ast.Attribute):
        upper = node.attr.upper()
        return any(word in upper for word in _DENY_WORDS)
    return False


def _call_denies(call: ast.Call) -> bool:
    values = list(call.args) + [k.value for k in call.keywords
                                if k.arg in ("status", "status_code", "code")]
    return any(_is_deny_value(v) for v in values)


def inline_evidence(func: ast.AST, limit: int = 3) -> List[str]:
    """Signs that a function body itself refuses unauthenticated or unauthorized callers."""
    found: List[str] = []

    def add(text: str) -> None:
        if text not in found:
            found.append(text)

    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            name = dotted(node.func)
            tail = last(name)
            if _DENY_NAME.search(tail):
                add(tail)
            elif tail == "abort" and _call_denies(node):
                add("abort(401/403)")
            elif tail.endswith(("HTTPException", "HTTPError", "Response", "JSONResponse",
                                "JsonResponse", "make_response")) and _call_denies(node):
                add(f"{tail} with 401/403")
            elif _CHECK_CALL.search(tail):
                add(f"{tail}()")
        elif isinstance(node, ast.Raise) and node.exc is not None:
            tail = last(dotted(node.exc))
            if _DENY_NAME.search(tail):
                add(tail)
        elif isinstance(node, ast.Return) and isinstance(node.value, ast.Tuple):
            if len(node.value.elts) >= 2 and _is_deny_value(node.value.elts[1]):
                add("returns 401/403")
        elif isinstance(node, ast.Attribute) and node.attr in _CHECK_ATTRS:
            add("." + node.attr)
        if len(found) >= limit:
            break
    return found
