from django_tables2 import RequestConfig
from nautobot.apps import views
from nautobot.dcim.models import Device
from nautobot.dcim.views import DeviceUIViewSet

from .api.serializers import ResultSerializer
from .choices import OUTCOMES
from .filters import ResultFilterSet
from .forms import ResultFilterForm
from .models import Result
from .tables import ResultTable


def shown(result):
    """What the page needs to say one result: the checks, what went wrong first."""
    order = list(OUTCOMES)
    checks = sorted(result.data.get("checks", []), key=lambda row: order.index(row["outcome"]))
    return {"result": result,
            "checks": [{**row, "said": OUTCOMES[row["outcome"]]} for row in checks],
            "more": result.data.get("change_count", 0) - len(result.data.get("changes", []))}


class ResultUIViewSet(views.ObjectDetailViewMixin, views.ObjectListViewMixin,
                      views.ObjectDestroyViewMixin, views.ObjectBulkDestroyViewMixin,
                      views.ObjectChangeLogViewMixin, views.ObjectNotesViewMixin):
    queryset = Result.objects.select_related("device")
    serializer_class = ResultSerializer
    table_class = ResultTable
    filterset_class = ResultFilterSet
    filterset_form_class = ResultFilterForm
    action_buttons = ("export",)        # results come from pyNSV, not from people

    def get_extra_context(self, request, instance):
        context = super().get_extra_context(request, instance)
        return {**context, **shown(instance)} if self.action == "retrieve" else context


class DeviceResultsView(views.ObjectView):
    """The tab on the page of a device: the last result, and the ones before."""

    queryset = Device.objects.all()
    template_name = "nautobot_pynsv/device.html"
    object_detail_content = DeviceUIViewSet.object_detail_content

    def get_extra_context(self, request, instance):
        allowed = request.user.has_perm("nautobot_pynsv.view_result")
        results = Result.objects.restrict(request.user, "view").filter(device=instance)
        latest = results.first() if allowed else None
        table = ResultTable(results, user=request.user, exclude=("pk", "device", "actions"))
        RequestConfig(request, {
            "paginator_class": views.EnhancedPaginator,
            "per_page": views.get_paginate_count(request)}).configure(table)
        return {**super().get_extra_context(request, instance),
                **(shown(latest) if latest else {}), "table": table, "active_tab": "pynsv"}
