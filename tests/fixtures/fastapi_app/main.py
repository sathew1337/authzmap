from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.security import OAuth2PasswordRequestForm

from .deps import require_admin
from .routers import admin, items
from .routers.public import router as public_router

app = FastAPI()
app.include_router(items.router)
app.include_router(public_router, prefix="/public")
app.include_router(admin.router, prefix="/admin", dependencies=[Depends(require_admin)])


def create_access_token(name):
    return name


@app.get("/health")
def health():
    return "ok"


@app.post("/login")
def login(name: str):
    return create_access_token(name)


@app.post("/token")
def token(form: Annotated[OAuth2PasswordRequestForm, Depends()]):
    return create_access_token(form.username)
