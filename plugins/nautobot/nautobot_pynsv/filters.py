from nautobot.apps.filters import (
    NaturalKeyOrPKMultipleChoiceFilter,
    NautobotFilterSet,
    SearchFilter,
)
from nautobot.dcim.models import Device

from .models import Result


class ResultFilterSet(NautobotFilterSet):
    q = SearchFilter(filter_predicates={"device__name": "icontains"})
    device = NaturalKeyOrPKMultipleChoiceFilter(queryset=Device.objects.all(),
                                                to_field_name="name", label="Device (name or ID)")

    class Meta:
        model = Result
        fields = ["id", "device", "verdict", "read", "tags"]
