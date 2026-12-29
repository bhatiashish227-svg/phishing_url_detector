from django.urls import path

from .views import CyberLoginView, CyberLogoutView, register_view

app_name = "accounts"

urlpatterns = [
    path("login/", CyberLoginView.as_view(), name="login"),
    path("register/", register_view, name="register"),
    path("logout/", CyberLogoutView.as_view(), name="logout"),
]
