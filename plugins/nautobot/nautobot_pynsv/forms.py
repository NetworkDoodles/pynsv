from django import forms
from nautobot.apps.forms import DynamicModelMultipleChoiceField, NautobotFilterForm, TagFilterField
from nautobot.dcim.models import Device

from .choices import VerdictChoices
from .models import Result


class ResultFilterForm(NautobotFilterForm):
    model = Result
    q = forms.CharField(required=False, label="Search")
    device = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False,
                                             to_field_name="name")
    verdict = forms.MultipleChoiceField(choices=VerdictChoices, required=False)
    tags = TagFilterField(model)
