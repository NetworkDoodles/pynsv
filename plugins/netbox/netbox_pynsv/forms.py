from dcim.models import Device, Site
from django import forms
from netbox.forms import NetBoxModelFilterSetForm
from utilities.forms.fields import DynamicModelMultipleChoiceField, TagFilterField

from .choices import VerdictChoices
from .models import Result


class ResultFilterForm(NetBoxModelFilterSetForm):
    model = Result
    device_id = DynamicModelMultipleChoiceField(queryset=Device.objects.all(), required=False,
                                                label="Device")
    site_id = DynamicModelMultipleChoiceField(queryset=Site.objects.all(), required=False,
                                              label="Site")
    verdict = forms.MultipleChoiceField(choices=VerdictChoices, required=False)
    tag = TagFilterField(model)
