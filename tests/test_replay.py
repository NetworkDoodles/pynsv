import pytest

from netplumb.replay import RecordingTransport, ReplayTransport, filename, scrub
from netplumb.transport import ReadOnlyError, TransportError, ensure_read_only


class Fake:
    def __init__(self, answers):
        self.answers, self.opened = answers, False

    def open(self):
        self.opened = True

    def send(self, command):
        return self.answers[command]

    def close(self):
        self.opened = False


def test_filename():
    assert filename("show ip bgp summary vrf all | json") == "show_ip_bgp_summary_vrf_all_json.txt"


@pytest.mark.parametrize("command", [
    "configure terminal", "reload", "show version\nreload", "show version ; reload", "write memory",
])
def test_only_show_commands_are_sent(command):
    with pytest.raises(ReadOnlyError):
        ensure_read_only(command)


def test_show_commands_pass():
    assert ensure_read_only("  show interfaces | json ") == "show interfaces | json"


@pytest.mark.parametrize("line, kept, gone", [
    ("username admin privilege 15 secret 9 $9$abc", "secret <removed>", "$9$abc"),
    ("snmp-server community s3cr3t RO", "snmp-server community <removed> RO", "s3cr3t"),
    (" key-string 7 0822455D0A16", "key-string <removed>", "0822455D0A16"),
    ('"encrypted-password": "$6$xyz"', '"encrypted-password": "<removed>"', "$6$xyz"),
])
def test_scrub_removes_secrets(line, kept, gone):
    cleaned = scrub(line)
    assert kept in cleaned and gone not in cleaned


def test_scrub_leaves_ordinary_output_alone():
    text = "GigabitEthernet1 is up, line protocol is up\n  Internet address is 10.0.12.1/30\n"
    assert scrub(text) == text


def test_record_then_replay(tmp_path):
    live = Fake({"show version": "Version 17.12\nenable secret 9 $9$hash\n"})
    recorder = RecordingTransport(live, tmp_path, "r1")
    recorder.open()
    seen = recorder.send("show version")
    recorder.close()
    assert "$9$hash" not in seen

    replay = ReplayTransport(tmp_path, "r1")
    replay.open()
    assert replay.send("show version") == seen
    with pytest.raises(TransportError, match="was not recorded"):
        replay.send("show clock")


def test_replay_without_a_recording_fails_on_open(tmp_path):
    with pytest.raises(TransportError, match="no recording"):
        ReplayTransport(tmp_path, "nobody").open()
