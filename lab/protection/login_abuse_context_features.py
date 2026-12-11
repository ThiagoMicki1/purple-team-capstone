"""Context projection for the isolated synthetic login-abuse follow-up."""

from login_abuse_features import FEATURES, project


DEVICE_STATES = frozenset(("recognized", "unfamiliar", "unknown"))
CONTEXT_FEATURES = ("device_unfamiliar", "device_unknown")
FEATURES_WITH_CONTEXT = FEATURES + CONTEXT_FEATURES


def project_with_context(history, timestamp, device_state):
    return add_device_context(project(history, timestamp), device_state)


def add_device_context(features, device_state):
    if device_state not in DEVICE_STATES:
        raise ValueError("Device state must be recognized, unfamiliar, or unknown")
    return features + [
        int(device_state == "unfamiliar"),
        int(device_state == "unknown"),
    ]


def early_warning_score(history_features, device_state):
    if device_state not in DEVICE_STATES:
        raise ValueError("Device state must be recognized, unfamiliar, or unknown")
    return float(history_features[1] +
                 (2 if device_state == "unfamiliar" else 1 if device_state == "unknown" else 0))
