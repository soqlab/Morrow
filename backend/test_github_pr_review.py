"""The pull-request review and its dry-run preview (services/github_pr_review).

Both asked the scanner for a result object (``scan_diff(...).get("findings")``) while the scanner
returns the list of findings, so every call ended in AttributeError; and the annotations read a
``pattern_id`` and a ``fix`` the scanner never produced. GitHub is replaced by recorders here.
"""

import re

from services import cicd_gate
from services import github_pr_review as review

DIFF = """diff --git a/app/keys.py b/app/keys.py
--- a/app/keys.py
+++ b/app/keys.py
@@ -1,2 +1,4 @@
 import os
+from Crypto.PublicKey import RSA
+key = RSA.generate(2048)
 print("ready")
"""

CLEAN = """diff --git a/app/readme.py b/app/readme.py
--- a/app/readme.py
+++ b/app/readme.py
@@ -1,1 +1,2 @@
 import os
+print("nothing to see")
"""


def test_the_scanner_returns_a_list_and_every_finding_names_its_pattern_and_its_fix():
    findings = cicd_gate.scan_diff(DIFF)
    assert isinstance(findings, list) and findings
    for finding in findings:
        assert finding["file"] == "app/keys.py"
        assert finding["pattern_id"] and finding["pattern_id"].startswith("python-")
        assert finding["fix"] and finding["fix"] == finding["pq_replacement"]
    assert cicd_gate.gate_passed(findings) is False
    assert cicd_gate.gate_passed(cicd_gate.scan_diff(CLEAN)) is True


def test_the_preview_answers_instead_of_crashing(monkeypatch):
    monkeypatch.setattr(review, "get_pr_diff", lambda token, owner, repo, number: DIFF)
    out = review.preview_pr_annotations("token", "acme", "web", 7)
    assert out["ok"] is True and out["dry_run"] is True
    assert out["findings_count"] == len(out["findings"]) >= 1
    assert out["gate_passed"] is False
    assert "app/keys.py" in out["summary_preview"]

    monkeypatch.setattr(review, "get_pr_diff", lambda token, owner, repo, number: CLEAN)
    clean = review.preview_pr_annotations("token", "acme", "web", 8)
    assert clean["ok"] is True and clean["findings_count"] == 0 and clean["gate_passed"] is True


def test_the_review_posts_annotations_that_carry_the_pattern_and_the_fix(monkeypatch):
    posted = {}
    monkeypatch.setattr(review, "_gh_get", lambda path, token, accept="": DIFF)
    monkeypatch.setattr(review, "_create_check_run", lambda token, owner, repo, sha, name: 41)

    def complete(token, owner, repo, check_run_id, conclusion, title, summary, annotations):
        posted.update(conclusion=conclusion, annotations=annotations, summary=summary, check_run_id=check_run_id)
        return {"id": check_run_id}

    monkeypatch.setattr(review, "_complete_check_run", complete)
    monkeypatch.setattr(review, "_post_pr_review", lambda token, owner, repo, number, body, event: {"event": event})

    out = review.review_pr("token", "acme", "web", 7, "a" * 40)
    assert out["ok"] is True, out
    assert out["conclusion"] == "failure" and out["gate_passed"] is False
    assert out["findings_count"] == out["annotations_posted"] >= 1
    assert out["review_response"] == {"event": "REQUEST_CHANGES"}
    for annotation in posted["annotations"]:
        assert annotation["path"] == "app/keys.py"
        assert annotation["title"].endswith("] ") is False, annotation["title"]     # the pattern id is there
        assert "Fix: " in annotation["raw_details"] and "ML-KEM" in annotation["raw_details"]


def test_text_from_a_pull_request_cannot_write_markdown_into_a_comment():
    hostile = "docs/[click](https://evil.example) @octocat <img src=x onerror=alert(1)> `rm -rf` **bold**.py"
    text = review.md_text(hostile)
    assert "[click](https://evil.example)" not in text
    assert "@octocat" not in text and "<img" not in text and "**bold**" not in text
    code = review.md_code(hostile)
    assert code.startswith("`") and code.endswith("`") and code.count("`") == 2

    diff = DIFF.replace("app/keys.py", "app/[x](https://evil.example)@octocat.py")
    summary = review._build_summary(cicd_gate.scan_diff(diff), False)
    assert "evil.example" in summary
    # The name appears only inside code spans, where neither a link nor a mention is read.
    outside_code = re.sub(r"`[^`]*`", "", summary)
    assert "evil.example" not in outside_code and "@octocat" not in outside_code
