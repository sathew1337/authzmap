from django.urls import include, path
from rest_framework.routers import DefaultRouter, SimpleRouter

from api import views

router = DefaultRouter()
router.register("users", views.UserViewSet)
router.register("tags", views.TagViewSet, basename="tag")
router.register("audit", views.AuditViewSet, basename="audit")
router.register("tenants", views.TenantViewSet, basename="tenant")

bare = SimpleRouter(trailing_slash=False)
bare.register("notes", views.NoteViewSet, basename="note")

urlpatterns = [
    path("api/", include([path("health/", views.health), *router.urls])),
    path("v2/", include((bare.urls, "v2"))),
    path("me/", views.ProfileViewSet.as_view({"get": "retrieve", "put": "update"})),
    path("mixed/", views.Mixed.as_view()),
    path("articles/", views.ArticleList.as_view()),
    path("articles/<int:pk>/", views.ArticleDetail.as_view()),
    path("feedback/", views.Feedback.as_view()),
    path("dashboard/", views.Dashboard.as_view()),
]
