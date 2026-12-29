from drf_spectacular.utils import extend_schema
from nautobot.apps.api import ReadOnlyModelViewSet
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response
from rest_framework.views import APIView

from ..filters import ResultFilterSet
from ..models import Result
from ..reports import NotAllowed, ReportSerializer, save
from .serializers import ResultSerializer


class ResultViewSet(ReadOnlyModelViewSet):
    queryset = Result.objects.all()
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
        except NotAllowed as exc:
            raise PermissionDenied() from exc
        return Response({"saved": [one.device.name for one in made], "unknown": unknown},
                        status=201)
