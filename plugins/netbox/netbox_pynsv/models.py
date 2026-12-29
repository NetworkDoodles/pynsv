from django.db import models
from django.urls import reverse
from netbox.models import NetBoxModel

from .choices import VerdictChoices


class Result(NetBoxModel):
    """What one run of pyNSV said about one device."""

    device = models.ForeignKey("dcim.Device", on_delete=models.CASCADE,
                               related_name="pynsv_results")
    verdict = models.CharField(max_length=20, choices=VerdictChoices)
    read = models.DateTimeField(help_text="When the device was read")
    data = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ("-read", "-pk")
        indexes = [models.Index(fields=("device", "-read"), name="netbox_pynsv_device_read")]

    def __str__(self):
        return f"{self.device} {self.read:%Y-%m-%d %H:%M}"

    def get_absolute_url(self):
        return reverse("plugins:netbox_pynsv:result", args=[self.pk])

    def get_verdict_color(self):
        return VerdictChoices.colors.get(self.verdict)

    @property
    def failed(self):
        return sum(row["outcome"] == "failed" for row in self.data.get("checks", []))
