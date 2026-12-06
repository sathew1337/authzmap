from typing import Annotated

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")


def get_db():
    yield None


def get_current_user(token: str = Depends(oauth2_scheme)):
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED)
    return {"name": "x"}


def require_admin(user=Depends(get_current_user)):
    if not user.get("admin"):
        raise HTTPException(status_code=403)
    return user


def get_item(item_id: int, user=Depends(get_current_user), db=Depends(get_db)):
    return {"id": item_id}


def tenant_gate(tenant: str):
    if tenant != "acme":
        raise HTTPException(403, "wrong tenant")


CurrentUser = Annotated[dict, Depends(get_current_user)]
