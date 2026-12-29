from nautobot.apps.ui import DistinctViewTab, TemplateExtension


class DeviceTab(TemplateExtension):
    model = "dcim.device"
    object_detail_tabs = [
        DistinctViewTab(weight=900, tab_id="pynsv", label="pyNSV",
                        url_name="plugins:nautobot_pynsv:device",
                        related_object_attribute="pynsv_results", hide_if_empty=True,
                        required_permissions=["nautobot_pynsv.view_result"])]


template_extensions = [DeviceTab]
