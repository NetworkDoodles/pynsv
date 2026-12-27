import shutil

import pytest


@pytest.fixture
def project(pytester, example):
    shutil.copytree(example, pytester.path, dirs_exist_ok=True)
    return pytester


def test_example_passes_against_the_before_recording(project):
    result = project.runpytest("--testbed", "testbed.yaml", "--replay", "recordings/before")
    result.assert_outcomes(passed=4)


def test_example_fails_on_the_device_that_changed(project):
    result = project.runpytest("--testbed", "testbed.yaml", "--replay", "recordings/after")
    result.assert_outcomes(passed=2, failed=2)
    result.stdout.fnmatch_lines([
        "*leaf1: BGP sessions no longer established: default|10.0.12.2*",
        "*leaf1: interfaces that were up are now down: Ethernet1*",
    ])


def test_device_tests_are_skipped_without_a_testbed(project):
    project.runpytest().assert_outcomes(skipped=2)


def test_live_tests_do_not_run_from_a_recording(project):
    project.makepyfile(test_live="""
        import pytest

        @pytest.mark.live
        def test_needs_a_real_device(device, learn):
            raise AssertionError("ran against a recording")
    """)
    result = project.runpytest("--testbed", "testbed.yaml", "--replay", "recordings/before",
                               "test_live.py")
    result.assert_outcomes(skipped=2)


def test_replay_and_record_together_is_a_usage_error(project):
    result = project.runpytest("--testbed", "testbed.yaml", "--replay", "a", "--record", "b")
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines(["*--replay and --record can't be used together*"])


def test_a_bad_testbed_is_a_usage_error(project):
    result = project.runpytest("--testbed", "missing.yaml")
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines(["*testbed file not found*"])


def test_a_missing_known_hosts_file_is_a_usage_error(project):
    result = project.runpytest("--testbed", "testbed.yaml", "--known-hosts", "missing")
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines(["*no file 'missing' with the devices' SSH keys*"])


def test_a_recording_needs_no_known_hosts_file(project):
    result = project.runpytest("--testbed", "testbed.yaml", "--replay", "recordings/before",
                               "--known-hosts", "missing")
    result.assert_outcomes(passed=4)


def test_a_folder_named_live_does_not_make_its_tests_live(project):
    folder = project.mkdir("live")
    shutil.copy(project.path / "test_change.py", folder / "test_change.py")
    shutil.copy(project.path / "baseline.json", folder / "baseline.json")
    result = project.runpytest("live", "--testbed", "testbed.yaml",
                               "--replay", "recordings/before")
    result.assert_outcomes(passed=4)
