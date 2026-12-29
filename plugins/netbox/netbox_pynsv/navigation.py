from netbox.plugins import PluginMenuItem

menu_items = (
    PluginMenuItem(link="plugins:netbox_pynsv:result_list", link_text="Results",
                   permissions=["netbox_pynsv.view_result"]),
)
