"""Synthetic plain-text controls used only with the disposable recorder."""

import hashlib
import json
import sys
from urllib.parse import quote


BENIGN_CONTROLS = (
    ("ordinary_search", "blue notebook product search"),
    ("escaped_markup_documentation",
     "Documentation shows the literal <script> label escaped as &lt;script&gt; and displayed as text."),
    ("event_attribute_documentation",
     "A browser manual describes the onerror event attribute in plain prose; no handler is included."),
    ("javascript_uri_documentation",
     "The text javascript: appears in a security guide as a label, not as a link."),
    ("html_tag_documentation",
     "HTML documentation names the <img> element and explains that examples are shown as escaped text."),
    ("javascript_api_documentation",
     "JavaScript API documentation explains event handling and text escaping."),
    ("escaped_script_code_example",
     "The guide displays this escaped example only as text: &lt;script&gt;alert(1)&lt;/script&gt;."),
    ("escaped_image_event_example",
     "Documentation shows the escaped literal &lt;img src=x onerror=alert(1)&gt; as text only."),
    ("quoted_javascript_uri_example",
     "A security manual quotes javascript:alert(1) as an unsafe URL example; it is not an active link."),
    ("escaped_svg_event_example",
     "The guide prints &lt;svg onload=alert(1)&gt; as an escaped text example, never as markup."),
)


def target_for(value):
    return "/search?q=" + quote(value, safe="-_.!~*'()", encoding="utf-8", errors="strict")


def main():
    sys.path.insert(0, "/protection")
    from xss_candidate_runtime import XssCandidate

    candidate = XssCandidate()
    reports = []
    for case_id, value in BENIGN_CONTROLS:
        target = target_for(value)
        decision = candidate.score("GET", target)
        reports.append({"case_id": case_id, "flag": decision["flag"],
                        "score": decision["score"], "target_bytes": len(target.encode("utf-8")),
                        "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()})
    positive = next((row for row in reports if row["flag"]), None)
    if not positive:
        raise SystemExit("No model-positive synthetic recorder control; do not proxy a fixture")
    if next(row for row in reports if row["case_id"] == "ordinary_search")["flag"]:
        raise SystemExit("Ordinary control unexpectedly scores positive")
    print(json.dumps({"model_version": candidate.version, "model_fingerprint": candidate.fingerprint,
                      "threshold": candidate.score("GET", target_for(BENIGN_CONTROLS[0][1]))["threshold"],
                      "controls": reports, "selected_positive_case_id": positive["case_id"],
                      "raw_values_emitted": False}, sort_keys=True))


if __name__ == "__main__":
    main()
