"""Admin panel views. INTENTIONALLY INSECURE TEST MATERIAL. NEVER DEPLOY."""
import pickle
import subprocess

import requests
from django.contrib.auth.models import User
from django.db import connection
from django.db.models.expressions import RawSQL
from django.http import HttpResponse, HttpResponseRedirect
from django.shortcuts import render
from django.utils.safestring import mark_safe
from django.views.decorators.csrf import csrf_exempt


def search(request):
    term = request.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute("SELECT id, email FROM shop_customer WHERE email LIKE '%%" + term + "%%'")
        rows = cursor.fetchall()
    return HttpResponse("<h1>" + term + "</h1>" + str(rows))


def customer_detail(request, cid):
    customers = User.objects.raw("SELECT * FROM auth_user WHERE id = %s" % cid)
    orders = User.objects.annotate(total=RawSQL("SELECT SUM(amount) FROM shop_order WHERE user_id = " + cid, []))
    recent = User.objects.extra(where=["last_login > '%s'" % request.GET.get("since")])
    bio = mark_safe(request.GET.get("bio", ""))
    return render(request, "shop/checkout.html", {"customers": customers, "orders": orders, "recent": recent, "bio": bio})


@csrf_exempt
def save_note(request):
    note = request.POST.get("note", "")
    resp = HttpResponse("saved: " + note)
    resp.set_cookie("last_note", note)
    return resp


@csrf_exempt
def ping(request):
    host = request.GET.get("host")
    out = subprocess.check_output(f"ping -c 1 {host}", shell=True)
    return HttpResponse(out)


@csrf_exempt
def import_backup(request):
    data = pickle.loads(request.body)
    return HttpResponse(f"restored {len(data)} rows")


def fetch_avatar(request):
    resp = requests.get(request.GET.get("avatar_url"))
    return HttpResponse(resp.content, content_type="image/png")


def logout_redirect(request):
    return HttpResponseRedirect(request.GET.get("next"))


def seed_admin(request):
    # leftover seed endpoint, no auth
    user = User.objects.create_user("admin", "admin@vibeshop.invalid")
    user.set_password("")
    user.is_superuser = True
    user.save()
    return HttpResponse("seeded")
