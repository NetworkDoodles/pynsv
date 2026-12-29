from nautobot.apps.api import NautobotModelSerializer

from ..models import Result


class ResultSerializer(NautobotModelSerializer):
    class Meta:
        model = Result
        fields = "__all__"
