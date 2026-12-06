from fastapi import APIRouter, Depends

from ..deps import get_current_user

router = APIRouter(prefix="/items", dependencies=[Depends(get_current_user)])


@router.get("/")
def list_items():
    return []


@router.post("/")
async def create_item():
    return {}
