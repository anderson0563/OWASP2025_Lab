import os


TRUE_VALUES = {"1", "true", "yes", "on", "vulnerable"}


def is_vulnerable() -> bool:
    return os.getenv("VULNERABLE", "true").strip().lower() in TRUE_VALUES


def mode_label() -> str:
    return "VULNERABLE" if is_vulnerable() else "FIXED"

