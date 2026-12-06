from ninja import NinjaAPI
from ninja.security import HttpBearer


class BearerAuth(HttpBearer):
    def authenticate(self, request, token):
        return token or None


api = NinjaAPI(auth=BearerAuth())


@api.get("/me")
def me(request):
    return {}


@api.get("/ping", auth=None)
def ping(request):
    return "pong"
