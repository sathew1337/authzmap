from fastapi import APIRouter, Depends

from ..deps import CurrentUser, get_db, get_item, tenant_gate

router = APIRouter()


@router.get("/ping")
def ping(db=Depends(get_db)):
    return "pong"


@router.get("/me")
def me(user: CurrentUser):
    return user


@router.get("/item/{item_id}")
def item(found=Depends(get_item)):
    return found


@router.get("/tenant/{tenant}", dependencies=[Depends(tenant_gate)])
def tenant():
    return {}
