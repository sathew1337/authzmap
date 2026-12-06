from django.contrib.auth.decorators import login_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.exceptions import PermissionDenied
from django.views import View
from django.views.decorators.csrf import csrf_exempt
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny


def home(request):
    return None


@login_required
def orders(request):
    return None


def reports(request):
    return None


class StaffView(LoginRequiredMixin, View):
    def get(self, request):
        return None

    def post(self, request):
        return None


def export(request):
    if not request.user.has_perm("shop.export"):
        raise PermissionDenied
    return None


@csrf_exempt
def webhook(request):
    return None


@api_view(["GET"])
@permission_classes([AllowAny])
def ping(request):
    return None


@api_view(["GET", "PUT"])
def me(request):
    return None


def legacy(request, pk):
    return None
