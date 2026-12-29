import django_tables2 as tables
from nautobot.apps.tables import BaseTable, ButtonsColumn, ToggleColumn

from .models import Result

VERDICT = ('<span class="badge bg-{{ record.verdict_class }}">'
           '{{ record.get_verdict_display }}</span>')


class ResultTable(BaseTable):
    pk = ToggleColumn()
    read = tables.DateTimeColumn(linkify=True, format="Y-m-d H:i:s")
    device = tables.Column(linkify=True)
    verdict = tables.TemplateColumn(VERDICT)
    changes = tables.Column(accessor="data__change_count", verbose_name="Changes",
                            orderable=False)
    failed = tables.Column(verbose_name="Failed checks", orderable=False)
    actions = ButtonsColumn(Result, buttons=("changelog", "delete"))

    class Meta(BaseTable.Meta):
        model = Result
        fields = ("pk", "read", "device", "verdict", "failed", "changes", "actions")
        default_columns = fields
