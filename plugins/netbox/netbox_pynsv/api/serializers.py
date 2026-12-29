from dcim.api.serializers import DeviceSerializer
from netbox.api.fields import ChoiceField
from netbox.api.serializers import NetBoxModelSerializer
from rest_framework import serializers

from ..choices import VerdictChoices
from ..models import Result


class ResultSerializer(NetBoxModelSerializer):
    url = serializers.HyperlinkedIdentityField(
        view_name="plugins-api:netbox_pynsv-api:result-detail")
    device = DeviceSerializer(nested=True)
    verdict = ChoiceField(choices=VerdictChoices)

    class Meta:
        model = Result
        fields = ("id", "url", "display", "device", "verdict", "read", "data", "tags",
                  "custom_fields", "created", "last_updated")
        brief_fields = ("id", "url", "display", "verdict", "read")
