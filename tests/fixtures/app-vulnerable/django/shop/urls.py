from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("users", views.UserViewSet)

urlpatterns = [
    path("invoices/<int:pk>/", views.invoice),
    path("search/", views.search),
    path("api/", include(router.urls)),
]
