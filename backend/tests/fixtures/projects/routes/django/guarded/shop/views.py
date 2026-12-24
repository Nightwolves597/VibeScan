# Views of the guarded Django fixture (VibeScan golden fixture).
from django.contrib.auth import authenticate, login
from django.contrib.auth.decorators import login_not_required
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponse, JsonResponse
from django.views import View
from django_ratelimit.decorators import ratelimit
from rest_framework import viewsets

from .models import Order, Profile


@login_not_required
@ratelimit(key="ip", rate="5/m", method="POST", block=True)
def login_view(request):
    user = authenticate(
        request, username=request.POST["username"], password=request.POST["password"]
    )
    if user is None:
        return JsonResponse({"error": "bad credentials"}, status=401)
    login(request, user)
    return JsonResponse({"ok": True})


def update_profile(request):
    profile = Profile.objects.get(user=request.user)
    profile.bio = request.POST["bio"]
    profile.save()
    return JsonResponse({"ok": True})


class ReportView(LoginRequiredMixin, View):
    def get(self, request):
        return HttpResponse("report")

    def post(self, request):
        return HttpResponse("saved")


class OrderViewSet(viewsets.ModelViewSet):
    queryset = Order.objects.all()
