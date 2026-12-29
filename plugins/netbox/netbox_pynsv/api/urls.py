from django.urls import path
from netbox.api.routers import NetBoxRouter

from . import views

app_name = "netbox_pynsv"
router = NetBoxRouter()
router.register("results", views.ResultViewSet)
urlpatterns = [path("reports/", views.ReportView.as_view(), name="report"), *router.urls]
