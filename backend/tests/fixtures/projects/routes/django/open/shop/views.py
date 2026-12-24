# Views of the open Django fixture: no sign-in checks anywhere (VibeScan golden fixture).
from django.contrib.auth import authenticate, login
from django.http import HttpResponse, JsonResponse
from django.views import View
from rest_framework import viewsets

from .models import Order, Profile


def login_view(request):
    user = authenticate(
        request, username=request.POST["username"], password=request.POST["password"]
    )
    if user is None:
        return JsonResponse({"error": "bad credentials"}, status=401)
    login(request, user)
    return JsonResponse({"ok": True})


def update_profile(request):
    profile = Profile.objects.get(pk=request.POST["id"])
    profile.bio = request.POST["bio"]
    profile.save()
    return JsonResponse({"ok": True})


class ReportView(View):
    def get(self, request):
        return HttpResponse("report")

    def post(self, request):
        return HttpResponse("saved")


def seed(request):
    Order.objects.bulk_create([Order(total=1) for _ in range(10)])
    return HttpResponse("seeded")


class OrderViewSet(viewsets.ModelViewSet):
    queryset = Order.objects.all()
