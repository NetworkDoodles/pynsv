from django.urls import path
from nautobot.apps.urls import NautobotUIViewSetRouter

from . import views

app_name = "nautobot_pynsv"
router = NautobotUIViewSetRouter()
router.register("results", views.ResultUIViewSet)
urlpatterns = [
    path("devices/<uuid:pk>/", views.DeviceResultsView.as_view(), name="device"),
    *router.urls,
]
