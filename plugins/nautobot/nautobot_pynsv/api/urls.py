from django.urls import path
from nautobot.apps.api import OrderedDefaultRouter

from . import views

app_name = "nautobot_pynsv-api"
router = OrderedDefaultRouter()
router.register("results", views.ResultViewSet)
urlpatterns = [path("reports/", views.ReportView.as_view(), name="report"), *router.urls]
