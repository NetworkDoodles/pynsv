"""pynsv setup: what it asks, what it writes, and that it writes nothing it hasn't tried."""
import getpass
import os
import sys

import pytest
import yaml

from pynsv import sources, wizard
from pynsv.cli import main
from pynsv.inventory import load_testbed
from test_suzieq_infrahub import server  # noqa: F401

ROW = {"namespace": "hq", "hostname": "leaf1", "address": "192.0.2.11", "os": "eos",
       "model": "vEOS", "vendor": "Arista", "version": "4.30", "status": "alive"}


class Person:
    """Gives the answers, and remembers the questions."""

    def __init__(self, monkeypatch):
        self.answers, self.hidden, self.asked = [], [], []
        monkeypatch.setattr("builtins.input", lambda what="": self.say(what, self.answers))
        monkeypatch.setattr(getpass, "getpass", lambda what="": self.say(what, self.hidden))
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)

    def say(self, what, answers):
        self.asked.append(what)
        if not answers:
            raise EOFError
        return answers.pop(0)


@pytest.fixture
def person(monkeypatch):
    for name in ("PYNSV_VAULT", "PYNSV_VAULT_KEY_FILE"):
        monkeypatch.delenv(name, raising=False)
    return Person(monkeypatch)


@pytest.fixture
def suzieq(server, monkeypatch):  # noqa: F811
    monkeypatch.delenv("SUZIEQ_TOKEN", raising=False)
    server.said = [ROW]
    return server


def test_an_integration(person, suzieq, tmp_path, capsys):
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text("# mine\ndevices:\n  r1: {host: 192.0.2.1, platform: iosxe}   # old\n")
    person.answers = ["netbocks", "suzieq", "nonsense", suzieq.url, "hostname", "namespace=hq", "y"]
    person.hidden = ["", "t0ken"]
    assert main(["setup", "integration", "--testbed", str(testbed)]) == 0
    text = testbed.read_text()
    assert text.startswith("# mine\ndevices:\n  r1: {host: 192.0.2.1, platform: iosxe}   # old\n")
    assert yaml.safe_load(text)["suzieq"] == {"url": suzieq.url, "filters": {"namespace": "hq"}}
    said = capsys.readouterr().out
    assert "t0ken" not in text + said and "gives 1 device(s)" in said
    assert "Set SUZIEQ_TOKEN before" in said and "SUZIEQ_TOKEN" not in os.environ
    assert suzieq.asked[-1][2]["access_token"] == "t0ken"


def test_the_login_goes_in_the_vault(person, suzieq, tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    from pynsv.vault import Vault
    (tmp_path / "keys").mkdir()
    vault = Vault.create(tmp_path / "vault.json", tmp_path / "keys" / "key")
    monkeypatch.setenv("PYNSV_VAULT", str(vault.path))
    monkeypatch.setenv("PYNSV_VAULT_KEY_FILE", str(vault.key_file))
    person.answers, person.hidden = [suzieq.url, "", "y"], ["t0ken"]
    testbed = tmp_path / "testbed.yaml"
    assert main(["setup", "integration", "suzieq", "--testbed", str(testbed)]) == 0
    assert vault.get("SUZIEQ_TOKEN") == "t0ken"
    sources.forget()
    assert list(load_testbed(testbed).devices) == ["leaf1"]


@pytest.mark.parametrize("answers", [["n"], ["y"], []], ids=["give up", "again", "gone"])
def test_what_doesnt_work_isnt_written(person, suzieq, tmp_path, answers, capsys):
    suzieq.code = 403
    person.answers, person.hidden = [suzieq.url, "", *answers], ["t0ken"]
    testbed = tmp_path / "testbed.yaml"
    assert main(["setup", "integration", "suzieq", "--testbed", str(testbed)]) in (1, 2)
    assert not testbed.exists() and not list(tmp_path.iterdir())
    assert "That didn't work" in capsys.readouterr().out


@pytest.mark.parametrize("text", ["{devices: {}}\n", "devices: {}\n...\n"])
def test_a_testbed_it_cant_add_to(person, suzieq, tmp_path, text, capsys):
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text(text)
    person.answers, person.hidden = [suzieq.url, "", "y"], ["t0ken"]
    assert main(["setup", "integration", "suzieq", "--testbed", str(testbed)]) == 2
    assert testbed.read_text() == text
    assert "Add this to it yourself" in capsys.readouterr().err


def test_one_that_is_there_already(person, tmp_path, capsys):
    testbed = tmp_path / "testbed.yaml"
    testbed.write_text("suzieq: {url: https://suzieq.example.com}\n")
    assert main(["setup", "integration", "suzieq", "--testbed", str(testbed)]) == 2
    assert "has SuzieQ already" in capsys.readouterr().err


def test_every_product_has_an_example():
    assert wizard._EXAMPLES.keys() == sources.NAMES.keys()
    for product, (address, filters) in wizard._EXAMPLES.items():
        table = {"table": "cmdb_ci_netgear"} if product == "servicenow" else {}
        sources.KINDS[product](url=address, filters=wizard._filters(filters), **table)


def test_servicenow_for_results_only(person, suzieq, tmp_path, monkeypatch, capsys):
    for name in ("SERVICENOW_TOKEN", "SERVICENOW_CLIENT_ID"):
        monkeypatch.delenv(name, raising=False)
    testbed = tmp_path / "testbed.yaml"
    person.answers, person.hidden = [suzieq.url, "Not A Table", "", "ann", "y"], ["s3cret"]
    assert main(["setup", "integration", "servicenow", "--testbed", str(testbed)]) == 0
    assert yaml.safe_load(testbed.read_text()) == {"servicenow": {"url": suzieq.url}}
    assert "hasn't been tried" in capsys.readouterr().out and not suzieq.asked


def test_servicenow_with_a_table(person, suzieq, tmp_path, monkeypatch):
    for name in ("SERVICENOW_TOKEN", "SERVICENOW_CLIENT_ID"):
        monkeypatch.delenv(name, raising=False)
    suzieq.said = {"result": []}
    testbed = tmp_path / "testbed.yaml"
    person.answers = [suzieq.url, "cmdb_ci_netgear", "location.name=HQ", "ann", "y"]
    person.hidden = ["s3cret"]
    assert main(["setup", "integration", "servicenow", "--testbed", str(testbed)]) == 0
    assert yaml.safe_load(testbed.read_text())["servicenow"]["table"] == "cmdb_ci_netgear"
    assert "cmdb_ci_netgear" in suzieq.asked[-1][1]


def test_filters():
    assert wizard._filters("a=1,2 b=x a=3") == {"a": ["1", "2", "3"], "b": "x"}
    with pytest.raises(ValueError, match="name=value"):
        wizard._filters("a= b")


def test_nobody_to_ask(monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    assert main(["setup", "integration"]) == 2
    assert "nobody to ask" in capsys.readouterr().err


# The server

@pytest.fixture
def made(tmp_path):
    """A certificate, a folder with devices and their keys."""
    pytest.importorskip("starlette")
    pytest.importorskip("joserfc")
    pytest.importorskip("cryptography")
    from test_serve import certificate
    certificate(tmp_path)
    (tmp_path / "known_hosts").touch()
    return tmp_path / "tls.pem", tmp_path / "tls.key"


@pytest.fixture
def idp():
    pytest.importorskip("joserfc")
    from idp import Idp
    one = Idp()
    yield one
    one.close()


def answers_for(idp, cert, key):
    return ["http://pynsv.example.com", "https://pynsv.corp.test", str(cert), "", str(key),
            idp.issuer, "", "", "", "", "net-ops, net-leads", "y", "reader"]


def test_a_server(person, idp, made, tmp_path, capsys):  # noqa: F811
    settings = tmp_path / "server.yaml"
    person.answers, person.hidden = answers_for(idp, *made), ["cl1ent", "dev1ce"]
    assert main(["setup", "server", str(settings)]) == 0
    said = capsys.readouterr().out
    assert "https://pynsv.corp.test/signed-in" in said and "Everything is there for" in said
    written = yaml.safe_load(settings.read_text())
    assert written["sign_on"]["operators"] == ["net-ops", "net-leads"]
    assert written["address"] == "https://pynsv.corp.test" and written["port"] == 443
    from pynsv.vault import Vault
    vault = Vault(tmp_path / "data" / "vault.json", tmp_path / "vault.key")
    assert vault.get("PYNSV_OIDC_CLIENT_SECRET") == "cl1ent"
    assert (vault.get("PYNSV_USERNAME"), vault.get("PYNSV_PASSWORD")) == ("reader", "dev1ce")
    assert "cl1ent" not in said + settings.read_text() and "dev1ce" not in said
    if os.name == "posix":
        assert settings.stat().st_mode & 0o077 == 0

    # Again: Enter keeps everything that is there.
    before = settings.read_text()
    person.answers, person.hidden = [""] * 12, []
    assert main(["setup", "server", str(settings)]) == 0
    assert settings.read_text() == before
    assert vault.get("PYNSV_PASSWORD") == "dev1ce"


def test_the_example_isnt_an_answer(person, tmp_path, capsys):
    pytest.importorskip("starlette")
    pytest.importorskip("joserfc")
    from pathlib import Path
    example = Path(__file__).parents[1] / "server" / "server.yaml"
    settings = tmp_path / "server.yaml"
    settings.write_text(example.read_text())
    person.answers = ["", "https://pynsv.corp.test", "", "", "", "https://sso.corp.test", "",
                      "", "", "", "ops", "n"]
    assert main(["setup", "server", str(settings)]) == 1
    said = capsys.readouterr().out
    assert "This can't be empty" in said and "at least one group" in said
    assert "vault_key: /etc/pynsv/vault.key" in said and "audit_log: /var/log/pynsv" in said
    assert settings.read_text() == example.read_text()
