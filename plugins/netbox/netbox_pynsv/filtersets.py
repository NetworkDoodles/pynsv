import django_filters
from dcim.models import Device, Site
from django.db.models import Q
from netbox.filtersets import NetBoxModelFilterSet
from utilities.filters import MultiValueDateTimeFilter

from .choices import VerdictChoices
from .models import Result


class ResultFilterSet(NetBoxModelFilterSet):
    device_id = django_filters.ModelMultipleChoiceFilter(queryset=Device.objects.all())
    device = django_filters.ModelMultipleChoiceFilter(
        field_name="device__name", queryset=Device.objects.all(), to_field_name="name")
    site_id = django_filters.ModelMultipleChoiceFilter(
        field_name="device__site", queryset=Site.objects.all())
    verdict = django_filters.MultipleChoiceFilter(choices=VerdictChoices)
    read = MultiValueDateTimeFilter()

    class Meta:
        model = Result
        fields = ("id",)

    def search(self, queryset, name, value):
        return queryset.filter(Q(device__name__icontains=value.strip()))
