from pyramid.httpexceptions import HTTPForbidden
from pyramid.security import NO_PERMISSION_REQUIRED
from pyramid.view import view_config, view_defaults


@view_config(route_name="home", renderer="json")
def home(request):
    return {}


@view_config(route_name="admin", permission="admin")
def admin(request):
    return {}


@view_config(route_name="login", permission=NO_PERMISSION_REQUIRED, request_method="POST")
def login(request):
    return {}


@view_defaults(route_name="api_item", permission="view")
class ItemViews:
    def __init__(self, request):
        self.request = request

    @view_config(request_method="GET")
    def get(self):
        return {}

    @view_config(request_method="DELETE", permission="edit")
    def delete(self):
        return {}


def legacy(request):
    if request.authenticated_userid is None:
        return HTTPForbidden()
    return {}
