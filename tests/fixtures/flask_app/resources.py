from flask_restful import Api, Resource

from .app import app
from .auth import requires_authorization

rest = Api(app, prefix="/rest")


class BaseResource(Resource):
    def options(self, login):
        return {}


class UserResource(BaseResource):
    @requires_authorization
    def get(self, login):
        return {}

    def post(self, login):
        return {}


rest.add_resource(UserResource, "/user/<login>")
