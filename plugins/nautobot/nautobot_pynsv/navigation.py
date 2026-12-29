from nautobot.apps.ui import NavMenuGroup, NavMenuItem, NavMenuTab

menu_items = (
    NavMenuTab(name="Apps", groups=(
        NavMenuGroup(name="pyNSV", items=(
            NavMenuItem(link="plugins:nautobot_pynsv:result_list", name="Results",
                        permissions=["nautobot_pynsv.view_result"]),
        )),
    )),
)
