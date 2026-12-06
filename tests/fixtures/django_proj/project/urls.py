from django.contrib import admin
from django.urls import include, path

from shop.api import router

urlpatterns = [
    path("admin/", admin.site.urls),
    path("", include("shop.urls")),
    path("api", include(router.urls)),
]
