"""Taking in what ``pynsv check --send`` gives."""
from dcim.models import Device
from django.db import transaction
from netbox.plugins import get_plugin_config
from rest_framework import serializers
from utilities.exceptions import PermissionsViolation

from .choices import VerdictChoices
from .models import Result

FORMAT = 1


class CheckRow(serializers.Serializer):
    check = serializers.CharField()
    outcome = serializers.ChoiceField(["passed", "failed", "not_checked", "skipped"])
    why = serializers.ListField(child=serializers.CharField(allow_blank=True))


class ChangeRow(serializers.Serializer):
    feature = serializers.CharField()
    kind = serializers.CharField()
    key = serializers.CharField(allow_blank=True, allow_null=True, required=False)
    field = serializers.CharField(allow_blank=True, allow_null=True, required=False)
    before = serializers.JSONField(allow_null=True, required=False)
    after = serializers.JSONField(allow_null=True, required=False)


class GapRow(serializers.Serializer):
    feature = serializers.CharField(allow_null=True)
    detail = serializers.CharField(allow_blank=True)


class Side(serializers.Serializer):
    name = serializers.CharField(allow_blank=True)
    created = serializers.CharField(allow_blank=True, allow_null=True)


class Data(serializers.Serializer):
    format = serializers.IntegerField()
    pynsv_version = serializers.CharField(max_length=50)
    live = serializers.BooleanField()
    baseline = Side(allow_null=True)
    change_count = serializers.IntegerField(min_value=0)
    changes = ChangeRow(many=True)
    not_compared = GapRow(many=True)
    checks = CheckRow(many=True)

    def validate_format(self, value):
        if value != FORMAT:
            raise serializers.ValidationError(
                "This pyNSV and this plugin don't go together. Update the older one.")
        return value


class Entry(serializers.Serializer):
    device = serializers.CharField(max_length=200)
    verdict = serializers.ChoiceField(VerdictChoices.values())
    read = serializers.DateTimeField()
    data = Data()


class ReportSerializer(serializers.Serializer):
    results = Entry(many=True, max_length=200)


def save(entries, user):
    """Keep them. What comes back are the results, and the names that aren't one device."""
    names = {entry["device"] for entry in entries}
    known = {}
    for device in Device.objects.restrict(user, "view").filter(name__in=names):
        known.setdefault(device.name, []).append(device)
    made, unknown = [], []
    with transaction.atomic():
        for entry in entries:
            devices = known.get(entry["device"], [])
            if len(devices) != 1:       # a name is only unique within a site
                unknown.append(entry["device"])
                continue
            result = Result(device=devices[0], verdict=entry["verdict"], read=entry["read"],
                            data=entry["data"])
            result.full_clean()
            result.save()
            made.append(result)
        # A permission can be for some devices only, and that shows once the result is there.
        allowed = Result.objects.restrict(user, "add").filter(pk__in=[one.pk for one in made])
        if allowed.count() != len(made):
            raise PermissionsViolation()
        for result in made:
            _forget(result.device)
    return made, unknown


def _forget(device):
    keep = max(1, int(get_plugin_config("netbox_pynsv", "keep")))
    old = Result.objects.filter(device=device).order_by("-read", "-pk")[keep:]
    Result.objects.filter(pk__in=[one.pk for one in old]).delete()
