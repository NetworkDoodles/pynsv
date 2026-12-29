from dcim.models import Device
from netbox.object_actions import BulkDelete, BulkExport, DeleteObject
from netbox.views import generic
from utilities.views import ViewTab, register_model_view

from .choices import OutcomeChoices
from .filtersets import ResultFilterSet
from .forms import ResultFilterForm
from .models import Result
from .tables import ResultTable

ORDER = ("failed", "not_checked", "passed", "skipped")


def shown(result):
    """What the page needs to say one result: the checks, what went wrong first."""
    said = {value: (label, color) for value, label, color in OutcomeChoices.CHOICES}
    checks = sorted(result.data.get("checks", []), key=lambda row: ORDER.index(row["outcome"]))
    return {"result": result,
            "checks": [{**row, "said": said[row["outcome"]]} for row in checks],
            "more": result.data.get("change_count", 0) - len(result.data.get("changes", []))}


@register_model_view(Result, "list", path="", detail=False)
class ResultListView(generic.ObjectListView):
    queryset = Result.objects.select_related("device")
    table = ResultTable
    filterset = ResultFilterSet
    filterset_form = ResultFilterForm
    actions = (BulkExport, BulkDelete)     # results come from pyNSV, not from people


@register_model_view(Result)
class ResultView(generic.ObjectView):
    queryset = Result.objects.select_related("device")
    actions = (DeleteObject,)

    def get_extra_context(self, request, instance):
        return shown(instance)


@register_model_view(Result, "delete")
class ResultDeleteView(generic.ObjectDeleteView):
    queryset = Result.objects.all()


@register_model_view(Result, "bulk_delete", path="delete", detail=False)
class ResultBulkDeleteView(generic.BulkDeleteView):
    queryset = Result.objects.select_related("device")
    filterset = ResultFilterSet
    table = ResultTable


def _latest(device):
    return Result.objects.filter(device=device).first()


@register_model_view(Device, "pynsv", path="pynsv")
class DeviceResultsView(generic.ObjectView):
    """The tab on the page of a device: the last result, and the ones before."""

    queryset = Device.objects.all()
    template_name = "netbox_pynsv/device.html"
    tab = ViewTab(label="pyNSV", permission="netbox_pynsv.view_result", weight=2500,
                  badge=lambda device: getattr(_latest(device), "get_verdict_display", str)(),
                  hide_if_empty=True)

    def get_extra_context(self, request, instance):
        results = Result.objects.restrict(request.user, "view").filter(device=instance)
        latest = results.first()
        table = ResultTable(results, exclude=("pk", "device", "actions"))
        table.configure(request)
        return {**(shown(latest) if latest else {}), "table": table}
