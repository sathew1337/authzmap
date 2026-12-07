from flask_appbuilder import BaseView, ModelRestApi, expose
from flask_appbuilder.api import BaseApi, protect, safe
from flask_appbuilder.security.decorators import has_access, has_access_api


class ReportView(BaseView):
    @expose("/list/")
    @has_access
    def list(self):
        return ""

    @expose("/download/<int:pk>", methods=["GET", "POST"])
    def download(self, pk):
        return ""


class HomeView(BaseView):
    route_base = ""

    @expose("/health")
    def health(self):
        return ""

    @expose("/warm_up/", methods=("POST",))
    @has_access_api
    def warm_up(self):
        return ""


class BaseProjectApi(BaseApi):
    version = "v2"


class ChartRestApi(BaseProjectApi):
    resource_name = "chart"

    @expose("/<pk>", methods=["GET"])
    @protect()
    @safe
    def get(self, pk):
        return ""

    @expose("/<pk>/thumbnail/", methods=["GET"])
    @safe
    def thumbnail(self, pk):
        return ""


class TagRestApi(ModelRestApi):
    @expose("/", methods=["DELETE"])
    @protect()
    def bulk_delete(self):
        return ""
