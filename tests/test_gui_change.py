"""From a comparison in the browser to a change in ServiceNow."""
from __future__ import annotations

import json

import pytest

pytest.importorskip("starlette")
pytest.importorskip("jinja2")

import re  # noqa: E402

from pynsv.gui import demo  # noqa: E402
from pynsv.gui.app import OFFERS  # noqa: E402
from test_gui import Browser  # noqa: E402
from test_itsm import CHANGE, server  # noqa: E402, F401


@pytest.fixture
def network(tmp_path, server):  # noqa: F811
    demo.fill(tmp_path)
    with (tmp_path / "testbed.yaml").open("a") as file:
        file.write(f"servicenow:\n  url: {server.url}\n")
    return Browser(tmp_path)


def key(text):
    return re.search(r'name="key" value="([^"]+)"', text)[1]


def test_what_is_shown_is_what_is_sent(network, server):  # noqa: F811
    assert "Put it on a change" in network.get("/compare")
    text = network.get("/change?number=chg0030001")
    assert "Put it on CHG0030001" in text and server.url in text
    assert "4 of 6 checks failed" in text
    assert server.asked == []           # looking sends nothing
    shown = re.search(r'<pre class="long">(.*?)</pre>', text, re.S)[1]
    back = network.post("/change", key=key(text))
    assert back.startswith("/compare?")
    assert "are on CHG0030001" in network.get(back)
    [page] = server.of("POST")
    assert page[2]["table_sys_id"] == CHANGE and page[2]["file_name"] in shown
    [note] = server.of("PATCH")
    assert "Vlan21" in shown and "Vlan21" in json.loads(note[4])["work_notes"]


def test_it_is_not_sent_twice(network, server):  # noqa: F811
    given = key(network.get("/change?number=CHG0030001"))
    network.post("/change", key=given)
    network.get("/")
    network.post("/change", key=given)
    assert "This was sent already" in network.get("/compare")
    network.post("/change", key="made up")
    assert len(server.of("PATCH")) == 1


def test_a_change_that_is_not_there(network, server):  # noqa: F811
    back = network.post("/change", key=key(network.get("/change?number=CHG0030009")))
    assert back.startswith("/change?") and back.endswith("number=CHG0030009")
    assert "has no CHG0030009" in network.get(back)
    assert not server.of("PATCH") + server.of("POST")


def test_only_from_a_page_of_ours(network, server):  # noqa: F811
    given = key(network.get("/change?number=CHG0030001"))
    answer = network.http.post("/change", data={"key": given},
                               headers={"Origin": "http://evil.example"})
    assert answer.status_code == 403
    assert server.asked == []


def test_without_a_login_it_says_what_to_set(network, monkeypatch):
    monkeypatch.delenv("SERVICENOW_PASSWORD")
    text = network.get("/change?number=CHG0030001")
    assert "SERVICENOW_PASSWORD" in text and 'name="key"' not in text


def test_a_password_is_on_no_page(network):
    for path in ("/compare", "/change?number=CHG0030001", "/integrations"):
        assert "sswörd" not in network.get(path)


def test_a_number_that_is_none(network):
    assert "isn&#39;t the number of a change" in network.get("/change?number=INC0010001", 400)


def test_old_offers_are_dropped(network):
    first = key(network.get("/change?number=CHG0030001"))
    for _ in range(OFFERS):
        network.get("/change?number=CHG0030001")
    assert len(network.gui.app.desk.offers) == OFFERS and first not in network.gui.app.desk.offers


def test_without_servicenow_there_is_a_way_to_it(tmp_path):
    demo.fill(tmp_path)
    browser = Browser(tmp_path)
    text = browser.get("/compare")
    assert "/integrations#servicenow" in text and 'action="/change"' not in text
    browser.get("/change?number=CHG0030001", 400)


def test_the_demo_stays_out_of_servicenow(network):
    network.gui.demo = True
    assert 'action="/change"' not in network.get("/compare")
    network.get("/change?number=CHG0030001", 400)


def test_the_page_says_which_ones_are_in_the_testbed(network, server):  # noqa: F811
    text = network.get("/integrations")
    assert text.count("In the testbed") == 1
    assert server.asked == []
