from django.contrib.auth.decorators import login_required
from django.utils.decorators import method_decorator
from django.views import View
from rest_framework import generics, mixins, viewsets
from rest_framework.decorators import action, detail_route
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import AllowAny, IsAdminUser, IsAuthenticated
from tenancy.views import TenantBaseViewSet


def health(request):
    return None


class UserViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]

    @action(detail=False, methods=["post"], permission_classes=[AllowAny])
    def reset_password(self, request):
        return None

    @action(detail=True, methods=["post"], permission_classes=[IsAdminUser],
            url_path="make-admin")
    def promote(self, request, pk=None):
        return None

    @action(detail=True)
    def avatar(self, request, pk=None):
        return None

    @avatar.mapping.delete
    def delete_avatar(self, request, pk=None):
        return None


class TagViewSet(mixins.ListModelMixin, mixins.CreateModelMixin, viewsets.GenericViewSet):
    lookup_field = "slug"

    def destroy(self, request, slug=None):
        if not request.user.is_staff:
            raise PermissionDenied()
        return None


class BaseAuditViewSet(viewsets.ReadOnlyModelViewSet):
    permission_classes = [IsAdminUser]

    @action(detail=False, methods=["get", "post"])
    def export(self, request):
        return None


class AuditViewSet(BaseAuditViewSet):
    queryset = None


class TenantViewSet(TenantBaseViewSet):
    queryset = None


class NoteViewSet(viewsets.ViewSet):
    permission_classes = [IsAuthenticated]

    def list(self, request):
        return None

    @detail_route(methods=["post"], permission_classes=[])
    def share(self, request, pk=None):
        return None


class ProfileViewSet(viewsets.ViewSet):
    def retrieve(self, request):
        return None

    @method_decorator(login_required)
    def update(self, request):
        return None


class Mixed(View):
    @method_decorator(login_required)
    def get(self, request):
        return None

    def post(self, request):
        return None


class ArticleList(generics.ListCreateAPIView):
    def post(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            raise PermissionDenied()
        return None


class ArticleDetail(generics.RetrieveUpdateDestroyAPIView):
    permission_classes = [IsAuthenticated]


@method_decorator(login_required, name="post")
class Feedback(View):
    def get(self, request):
        return None

    def post(self, request):
        return None


@method_decorator(login_required, name="dispatch")
class Dashboard(View):
    def get(self, request):
        return None

    def post(self, request):
        return None
