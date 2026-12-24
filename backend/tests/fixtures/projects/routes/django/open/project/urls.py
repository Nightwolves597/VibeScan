# URL configuration of the open Django fixture (VibeScan golden fixture).
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from shop import views

router = DefaultRouter()
router.register(r"orders", views.OrderViewSet)

urlpatterns = [
    path("login/", views.login_view),
    path("profile/update/", views.update_profile),
    path("reports/", views.ReportView.as_view()),
    path("debug/seed/", views.seed),
    path("api/", include(router.urls)),
]
