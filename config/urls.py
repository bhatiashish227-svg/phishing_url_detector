"""Root URL configuration for Phishing URL Detection System."""

from django.contrib import admin
from django.urls import include, path

admin.site.site_header = "PhishGuard SOC Administration"
admin.site.site_title = "PhishGuard Admin"
admin.site.index_title = "Security Operations & Scan Management"

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("accounts.urls")),
    path("", include("scanner.urls")),
]
