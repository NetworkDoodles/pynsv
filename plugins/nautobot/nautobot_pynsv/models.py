from django.db import models
from nautobot.apps.models import PrimaryModel, extras_features

from .choices import VerdictChoices


@extras_features("custom_links", "custom_validators", "export_templates", "graphql", "webhooks")
class Result(PrimaryModel):
    """What one run of pyNSV said about one device."""

    device = models.ForeignKey("dcim.Device", on_delete=models.CASCADE,
                               related_name="pynsv_results")
    verdict = models.CharField(max_length=20, choices=VerdictChoices)
    read = models.DateTimeField(help_text="When the device was read")
    data = models.JSONField(default=dict, blank=True)

    natural_key_field_names = ["pk"]

    class Meta:
        ordering = ("-read", "-created")
        indexes = [models.Index(fields=("device", "-read"), name="nautobot_pynsv_device_read")]

    def __str__(self):
        return f"{self.device} {self.read:%Y-%m-%d %H:%M}"

    @property
    def verdict_class(self):
        return VerdictChoices.CSS_CLASSES.get(self.verdict, "secondary")

    @property
    def failed(self):
        return sum(row["outcome"] == "failed" for row in self.data.get("checks", []))
