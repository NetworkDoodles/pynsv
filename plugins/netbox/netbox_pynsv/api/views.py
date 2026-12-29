from drf_spectacular.utils import extend_schema
from netbox.api.viewsets import NetBoxReadOnlyModelViewSet
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView
from utilities.exceptions import PermissionsViolation

from ..filtersets import ResultFilterSet
from ..models import Result
from ..reports import ReportSerializer, save
from .serializers import ResultSerializer


class ResultViewSet(NetBoxReadOnlyModelViewSet):
    queryset = Result.objects.prefetch_related("device", "tags")
    serializer_class = ResultSerializer
    filterset_class = ResultFilterSet


class ReportView(APIView):
    """Where ``pynsv check --send`` goes."""

    queryset = Result.objects.all()     # so the permission asked for is to add a result

    @extend_schema(request=ReportSerializer, responses={201: dict})
    def post(self, request):
        report = ReportSerializer(data=request.data)
        report.is_valid(raise_exception=True)
        try:
            made, unknown = save(report.validated_data["results"], request.user)
        except PermissionsViolation as exc:
            raise PermissionDenied() from exc
        return Response({"saved": [one.device.name for one in made], "unknown": unknown},
                        status=201)
