from netbox.plugins import PluginConfig

__version__ = "0.1.0"


class PynsvConfig(PluginConfig):
    name = "netbox_pynsv"
    verbose_name = "pyNSV"
    description = "Shows the results of pyNSV checks on the page of a device"
    version = __version__
    author = "David Henderson"
    author_email = "dhenderson@networkdoodles.com"
    base_url = "pynsv"
    min_version = "4.7.0"
    max_version = "4.7.99"
    default_settings = {
        "keep": 20,         # results of one device. Older ones are deleted
    }


config = PynsvConfig
