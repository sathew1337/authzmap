from functools import wraps

from flask import abort, g


def requires_capability(name):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if name not in g.capabilities:
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def owner_gate(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if g.user.id != kwargs["id"]:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


def requires_authorization(fn):
    return fn
