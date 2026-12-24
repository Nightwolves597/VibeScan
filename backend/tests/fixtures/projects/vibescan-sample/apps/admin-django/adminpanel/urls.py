from django.urls import path

from shop import views

urlpatterns = [
    path("search/", views.search),
    path("customer/<str:cid>/", views.customer_detail),
    path("notes/save/", views.save_note),
    path("diagnostics/ping/", views.ping),
    path("import/", views.import_backup),
    path("avatar/fetch/", views.fetch_avatar),
    path("logout/", views.logout_redirect),
    path("debug/seed/", views.seed_admin),
]
