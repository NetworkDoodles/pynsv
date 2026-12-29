import django_tables2 as tables
from netbox.tables import NetBoxTable, columns

from .models import Result


class ResultTable(NetBoxTable):
    read = columns.DateTimeColumn(linkify=True)
    device = tables.Column(linkify=True)
    verdict = columns.ChoiceFieldColumn()
    changes = tables.Column(accessor="data__change_count", verbose_name="Changes",
                             orderable=False)
    failed = tables.Column(verbose_name="Failed checks", orderable=False)
    actions = columns.ActionsColumn(actions=("delete", "changelog"))

    class Meta(NetBoxTable.Meta):
        model = Result
        fields = ("pk", "id", "read", "device", "verdict", "failed", "changes", "created",
                  "actions")
        default_columns = ("read", "device", "verdict", "failed", "changes")
