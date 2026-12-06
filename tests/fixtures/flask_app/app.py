from flask import Blueprint, Flask, abort, g
from flask_login import current_user, login_required

from .auth import owner_gate, requires_capability

app = Flask(__name__)
admin = Blueprint("admin", __name__, url_prefix="/admin")
api = Blueprint("api", __name__, url_prefix="/ignored")


@app.route("/")
def index():
    return "hello"


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    return "me"


@app.get("/notes/<int:note_id>")
def note(note_id):
    if not current_user.is_authenticated:
        abort(401)
    return "note"


@admin.before_request
def admin_only():
    if not g.user.is_admin:
        abort(403)


@admin.route("/users")
def admin_users():
    return "users"


@api.post("/items")
@requires_capability("items:write")
def create_item():
    return "created"


@api.delete("/items/<id>")
@owner_gate
def delete_item(id):
    return "deleted"


@api.get("/health")
def health():
    return "ok"


app.register_blueprint(admin)
app.register_blueprint(api, url_prefix="/api/v1")
