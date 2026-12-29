from nautobot.apps.choices import ChoiceSet


class VerdictChoices(ChoiceSet):
    PASSED = "passed"
    CHANGED = "changed"
    FAILED = "failed"
    INCOMPLETE = "incomplete"

    CHOICES = (
        (PASSED, "Passed"),
        (CHANGED, "Changed"),
        (FAILED, "Failed"),
        (INCOMPLETE, "Incomplete"),
    )
    CSS_CLASSES = {PASSED: "success", CHANGED: "warning", FAILED: "danger",
                   INCOMPLETE: "secondary"}


# How one check went, as pyNSV calls it: the words and the colour, what went wrong first.
OUTCOMES = {
    "failed": ("Failed", "danger"),
    "not_checked": ("Not checked", "warning"),
    "passed": ("Passed", "success"),
    "skipped": ("Skipped", "secondary"),
}
