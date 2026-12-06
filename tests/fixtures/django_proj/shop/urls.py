from django.contrib.auth.decorators import login_required
from django.urls import path, re_path

from . import views

urlpatterns = [
    path("", views.home),
    path("orders/", views.orders),
    path("reports/", login_required(views.reports)),
    path("staff/", views.StaffView.as_view()),
    path("export/", views.export),
    path("hook/", views.webhook),
    path("api/ping/", views.ping),
    path("api/me/", views.me),
]

urlpatterns += [
    re_path(r"^legacy/(?P<pk>\d+)/$", views.legacy),
]
