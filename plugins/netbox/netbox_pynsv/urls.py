from django.urls import include, path
from utilities.urls import get_model_urls

from . import views  # noqa: F401  (registers them)

urlpatterns = [
    path("results/", include(get_model_urls("netbox_pynsv", "result", detail=False))),
    path("results/<int:pk>/", include(get_model_urls("netbox_pynsv", "result"))),
]
