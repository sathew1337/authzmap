from rest_framework import permissions, routers, viewsets

router = routers.DefaultRouter()


class ProductViewSet(viewsets.ModelViewSet):
    permission_classes = [permissions.IsAuthenticatedOrReadOnly]


class OrderViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = None


class OpenViewSet(viewsets.ViewSet):
    permission_classes = []

    def list(self, request):
        return None


router.register(r"products", ProductViewSet)
router.register("orders", OrderViewSet, basename="order")
router.register("open", OpenViewSet, basename="open")
