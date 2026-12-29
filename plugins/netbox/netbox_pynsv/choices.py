from utilities.choices import ChoiceSet


class VerdictChoices(ChoiceSet):
    PASSED = "passed"
    CHANGED = "changed"
    FAILED = "failed"
    INCOMPLETE = "incomplete"

    CHOICES = [
        (PASSED, "Passed", "green"),
        (CHANGED, "Changed", "orange"),
        (FAILED, "Failed", "red"),
        (INCOMPLETE, "Incomplete", "yellow"),
    ]


class OutcomeChoices(ChoiceSet):
    """How one check went, as pyNSV calls it."""

    CHOICES = [
        ("passed", "Passed", "green"),
        ("failed", "Failed", "red"),
        ("not_checked", "Not checked", "yellow"),
        ("skipped", "Skipped", "gray"),
    ]
