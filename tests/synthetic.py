"""Tiny synthetic corpus for model tests. No real email data."""
import random

PHISH = [
    "verify your account password immediately or it will be suspended",
    "confirm your identity bank details urgent login now",
    "your account is locked click the link to restore access",
    "security alert update your password to avoid closure",
]
SPAM = [
    "buy cheap pills discount offer limited time winner prize",
    "huge sale free gift exclusive deal order today",
    "make money fast work from home guaranteed income",
    "win a free vacation claim your reward coupon",
]
LEGIT = [
    "meeting agenda for tomorrow please review the attached notes",
    "lunch at noon see you in the cafeteria project update",
    "quarterly report draft attached let me know your comments",
    "schedule the call with the team about the release plan",
]
FILLER = ["alpha", "beta", "gamma", "delta", "omega", "sigma", "kappa", "theta"]


def make_corpus(n_per_class: int = 40, seed: int = 0) -> tuple[list[str], list[str]]:
    rng = random.Random(seed)
    texts: list[str] = []
    labels: list[str] = []
    for label, templates in (("phishing", PHISH), ("spam", SPAM), ("legitimate", LEGIT)):
        for _ in range(n_per_class):
            text = f"{rng.choice(templates)} {rng.choice(FILLER)} {rng.choice(FILLER)}"
            texts.append(text)
            labels.append(label)
    return texts, labels
