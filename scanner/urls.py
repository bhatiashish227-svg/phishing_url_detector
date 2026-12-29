from django.urls import path

from . import views

app_name = "scanner"

urlpatterns = [
    path("", views.dashboard_view, name="dashboard"),
    path("scan/", views.scan_submit_view, name="scan_submit"),
    path("scan/<int:pk>/", views.scan_detail_view, name="scan_detail"),
    path("scan/<int:pk>/delete/", views.scan_delete_view, name="scan_delete"),
    path("history/", views.history_view, name="history"),
    path("examples/", views.safe_examples_view, name="examples"),
    path("about/", views.about_view, name="about"),
]
