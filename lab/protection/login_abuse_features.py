"""Causal features for the PT-LOGIN-RATE-001 lab detector."""

from collections import deque


WINDOW_SECONDS = 300
MAX_HISTORY = 20
FEATURES = (
    "attempts_5m",
    "failures_5m",
    "successes_5m",
    "failure_fraction_5m",
    "consecutive_failures",
    "seconds_since_last",
)


def project(history, timestamp):
    cutoff = timestamp - WINDOW_SECONDS
    recent = [(when, outcome) for when, outcome in history if cutoff < when < timestamp]
    failures = sum(outcome == "failure" for _, outcome in recent)
    attempts = len(recent)
    consecutive = 0
    for _, outcome in reversed(recent):
        if outcome != "failure":
            break
        consecutive += 1
    return [
        min(attempts, MAX_HISTORY),
        min(failures, MAX_HISTORY),
        min(attempts - failures, MAX_HISTORY),
        failures / attempts if attempts else 0.0,
        min(consecutive, MAX_HISTORY),
        min(timestamp - recent[-1][0], WINDOW_SECONDS) if recent else WINDOW_SECONDS,
    ]


def rate_limit_decision(history, timestamp):
    cutoff = timestamp - WINDOW_SECONDS
    return sum(when > cutoff and when < timestamp and outcome == "failure"
               for when, outcome in history) >= 10


def append_outcome(history, timestamp, outcome):
    cutoff = timestamp - WINDOW_SECONDS
    while history and history[0][0] <= cutoff:
        history.popleft()
    history.append((timestamp, outcome))
    while len(history) > MAX_HISTORY:
        history.popleft()


def new_history():
    return deque(maxlen=MAX_HISTORY)
