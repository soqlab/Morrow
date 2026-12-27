"""Watching and changing (services/code_watch, services/code_autofix, routers/code_watch).

Morrow reads the pull requests and pushes of the repositories an administrator switched on, writes
one check per commit and one comment per pull request, and opens the fix requests it is allowed to
open by itself. GitHub is replaced by a recorder that answers like api.github.com: nothing here
reaches a network. Reuses the real-stack fixture from test_invite_landing.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import uuid
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from test_invite_landing import PASSWORD, api_fixture, make_org  # noqa: F401  (api_fixture registers the "api" fixture)

from services import code_autofix as auto
from services import code_hosts as ch
from services import code_watch as cw

ORG = "org-acme"
OTHER = "org-globex"
RSA_PATCH = "@@ -0,0 +1,2 @@\n+from Crypto.PublicKey import RSA\n+key = RSA.generate(2048)\n"
CLEAN_PATCH = "@@ -0,0 +1,1 @@\n+print('nothing to see')\n"


def sha(n):
    return f"{n:040x}"


class GitHub:
    """Answers like api.github.com for the calls watching and changing make, and records each one."""

    def __init__(self):
        self.calls = []
        self.repos = {"acme/web": {"id": 101, "full_name": "acme/web", "default_branch": "main", "permissions": {"push": True}},
                      "globex/api": {"id": 202, "full_name": "globex/api", "default_branch": "main", "permissions": {"push": True}}}
        self.pr_files = {}
        self.compare = []
        self.contents = {}
        self.fail = []
        self._next = 500

    def _id(self):
        self._next += 1
        return self._next

    def __call__(self, method, url, headers, body=None, form=None, allow=(), raw=False):
        parts = urlsplit(url)
        assert parts.netloc == "api.github.com", url
        self.calls.append({"method": method, "path": parts.path, "query": parts.query,
                           "token": headers.get("Authorization", ""), "body": body})
        for failing_method, pattern in self.fail:
            if failing_method == method and re.search(pattern, parts.path):
                raise ch._http_error(500, {"message": "boom"})
        status, payload = self.answer(method, parts.path, parts.query, body)
        if status >= 400 and status not in allow:
            raise ch._http_error(status, payload)
        return status, payload

    def answer(self, method, path, query, body):
        if method == "GET" and path == "/user":
            return 200, {"login": "octo"}
        m = re.fullmatch(r"/repos/([^/]+/[^/]+)", path)
        if method == "GET" and m:
            repo = self.repos.get(m.group(1))
            return (200, repo) if repo else (404, {"message": "Not Found"})
        m = re.fullmatch(r"/repos/[^/]+/[^/]+/pulls/(\d+)/files", path)
        if method == "GET" and m:
            page = int(parse_qs(query).get("page", ["1"])[0])
            return 200, self.pr_files.get(int(m.group(1)), [])[(page - 1) * 100: page * 100]
        if method == "GET" and "/compare/" in path:
            return 200, {"files": self.compare}
        if method == "GET" and re.search(r"/commits/[0-9a-f]{40}$", path):
            return 200, {"files": self.compare}
        if method == "POST" and path.endswith("/check-runs"):
            return 201, {"id": self._id()}
        if method == "PATCH" and re.search(r"/check-runs/\d+$", path):
            return 200, {}
        if method == "POST" and re.search(r"/statuses/[0-9a-f]{40}$", path):
            return 201, {}
        if method == "POST" and re.search(r"/issues/\d+/comments$", path):
            return 201, {"id": self._id()}
        if method == "PATCH" and re.search(r"/issues/comments/\d+$", path):
            return 200, {}
        if method == "GET" and "/git/ref/heads/" in path:
            return 200, {"object": {"sha": "b" * 40}}
        if method == "POST" and path.endswith("/git/refs"):
            return 201, {}
        m = re.search(r"/contents/(.+)$", path)
        if method == "GET" and m:
            text = self.contents.get(unquote(m.group(1)))
            if text is None:
                return 404, {"message": "Not Found"}
            return 200, {"content": base64.b64encode(text.encode()).decode(), "sha": "s1"}
        if method == "PUT" and m:
            return 201, {}
        if method == "POST" and path.endswith("/pulls"):
            number = self._id()
            return 201, {"html_url": f"https://github.com/acme/web/pull/{number}", "number": number}
        raise AssertionError(f"unexpected call {method} {path}")

    def made(self, method, pattern):
        return [c for c in self.calls if c["method"] == method and re.search(pattern, c["path"])]


@pytest.fixture
def stack(api, monkeypatch):
    client, app = api
    monkeypatch.setattr(ch, "_ready", False)
    monkeypatch.setattr(cw, "_ready_for", "")
    monkeypatch.setattr(ch, "_require_public_host", lambda host: None)
    monkeypatch.setattr(app, "_broker_reachable", lambda *a, **k: False)
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    for name in ("MORROW_CODE_WATCH_MAX_RUNS_PER_HOUR", "MORROW_CODE_WATCH_MAX_FILES", "MORROW_CODE_WATCH_MAX_DIFF_BYTES",
                 "MORROW_CODE_AUTO_MAX_REQUESTS_PER_HOUR"):
        monkeypatch.delenv(name, raising=False)
    github = GitHub()
    monkeypatch.setattr(ch, "_http", github)
    make_org(client, ORG, "Acme")
    return client, app, github


def login(client, app, role="admin", org=ORG):
    email = f"{role}-{org}@acme.example"
    with app._db() as db:
        app._issuer_create_user(db, email, PASSWORD, "", role, org)
    token = client.post("/auth/login", json={"email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": "Bearer " + token}


def register(client, auth, org=ORG, repo="acme/web", token="github_pat_acme_0001", watching=True, changing=False,
             block=False, org_watching=True):
    """A personal-token connection, its source, one repository, and the switches."""
    connection = ch.add_connection(org, "github", token)
    made = client.post("/code-watch/sources", json={"kind": "connection", "ref": connection["id"]}, headers=auth)
    assert made.status_code == 200, made.text
    source = made.json()["source"]
    added = client.post("/code-watch/repos", headers=auth, json={
        "source_id": source["id"], "repository": repo, "watching": watching, "changing": changing, "block_on_findings": block})
    assert added.status_code == 200, added.text
    if org_watching:
        assert client.put("/code-watch/settings", json={"watching": True}, headers=auth).status_code == 200
    return source, added.json()["repo"]


def pr_event(number=7, head=1, action="opened", repo="acme/web", repo_id=101, fork=False, installation=None, merged=False):
    payload = {
        "action": action, "number": number,
        "repository": {"id": repo_id, "full_name": repo, "default_branch": "main"},
        "pull_request": {"number": number, "html_url": f"https://github.com/{repo}/pull/{number}", "merged": merged,
                         "head": {"sha": sha(head), "ref": "feature", "repo": {"id": 999 if fork else repo_id}},
                         "base": {"ref": "main"}},
    }
    if installation:
        payload["installation"] = {"id": installation}
    return payload


def push_event(after=1, before=9, ref="refs/heads/main", repo="acme/web", repo_id=101, installation=None):
    payload = {"ref": ref, "before": sha(before), "after": sha(after),
               "repository": {"id": repo_id, "full_name": repo, "default_branch": "main"}}
    if installation:
        payload["installation"] = {"id": installation}
    return payload


def deliver(client, path, secret, event, payload, delivery=None):
    body = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return client.post(path, content=body, headers={
        "X-GitHub-Event": event, "X-GitHub-Delivery": delivery or uuid.uuid4().hex,
        "X-Hub-Signature-256": signature, "content-type": "application/json"})


def runs(client, auth):
    return client.get("/code-watch/runs", headers=auth).json()["runs"]


def audit(client, auth, action):
    items = client.get(f"/audit/logs?action={action}", headers=auth).json()["items"]
    for item in items:
        if "details" not in item:
            item["details"] = json.loads(item.get("details_json") or "{}")
    return items


# ── The defects found in the read-through ───────────────────────────────────────────────────────

def test_the_guardrail_reads_what_a_change_touches_not_the_whole_file():
    from services.remediation_workflow import guardrail_reason, guardrail_reason_for_change

    untouched_iam = ("--- a/main.tf\n+++ b/main.tf\n@@ -1,6 +1,6 @@\n resource \"aws_iam_role\" \"app\" {\n   name = \"app\"\n }\n"
                     " resource \"aws_lb_listener\" \"web\" {\n-  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n"
                     "+  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n }\n")
    whole_file = ("resource \"aws_iam_role\" \"app\" {\n  name = \"app\"\n}\nresource \"aws_lb_listener\" \"web\" {\n"
                  "  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-2021-06\"\n}\n")
    assert guardrail_reason(whole_file)                       # what the post-check used to be given
    assert guardrail_reason_for_change(untouched_iam) == ""
    touching = untouched_iam.replace("+  ssl_policy", "+  role = aws_iam_role.app.arn\n+  ssl_policy")
    assert "IAM" in guardrail_reason_for_change(touching)
    firewall = "--- a/net.tf\n+++ b/net.tf\n@@ -1,1 +1,2 @@\n context\n+resource \"google_compute_firewall\" \"open\" {}\n"
    assert guardrail_reason_for_change(firewall)


def test_a_suggested_fix_is_not_refused_for_an_iam_block_it_did_not_touch(stack, monkeypatch):
    client, app, _github = stack
    auth = login(client, app, "operator")
    from db import upsert_repository

    with cw.org_context(ORG):
        repo = upsert_repository("acme/infra", "https://github.com/acme/infra")
    original = ("resource \"aws_iam_role\" \"app\" {\n  name = \"app\"\n}\nresource \"aws_lb_listener\" \"web\" {\n"
                "  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n")
    updated = original.replace("ELBSecurityPolicy-2016-08", "ELBSecurityPolicy-TLS13-1-2-2021-06")
    monkeypatch.setattr(app, "_github_repo_token_or_502", lambda credential_id, repo_name: "token")
    monkeypatch.setattr(app, "_github_get_file", lambda owner, repo_name, path, ref, token: {"ok": True, "sha": "s", "content": original})
    monkeypatch.setattr(app, "_openai_chat", lambda prompt, **kw: {"ok": True, "json": {"choices": [{"message": {"content": updated}}]}})
    body = {"asset_key": "lb.acme.example:443", "repository_id": int(repo["id"]), "file_path": "main.tf",
            "vulnerability": "Listener allows TLS 1.0", "github_credential_id": 1, "ref": "main"}
    ok = client.post("/remediations/suggest", json=body, headers=auth)
    assert ok.status_code == 200, ok.text

    adds_iam = updated.replace("resource \"aws_lb_listener\"", "resource \"aws_iam_policy\" \"extra\" {}\nresource \"aws_lb_listener\"")
    monkeypatch.setattr(app, "_openai_chat", lambda prompt, **kw: {"ok": True, "json": {"choices": [{"message": {"content": adds_iam}}]}})
    refused = client.post("/remediations/suggest", json={**body, "asset_key": "lb2.acme.example:443"}, headers=auth)
    assert refused.status_code == 400 and "IAM" in refused.text


class _Response:
    def __init__(self, payload):
        self._payload = json.dumps(payload).encode()

    def read(self):
        return self._payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _legacy_github(monkeypatch, existing):
    """urlopen for the legacy autopilot path: ``existing`` maps a path to the text already there."""
    import io
    import urllib.error
    import urllib.request

    seen = []

    def urlopen(req, timeout=0):
        url, method = req.full_url, req.get_method()
        seen.append((method, url, json.loads(req.data.decode()) if req.data else None))
        m = re.search(r"/contents/([^?]+)", url)
        if method == "GET" and m:
            text = existing.get(m.group(1)) if "ref=main" in url else None
            if text is None:
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO(b'{"message": "Not Found"}'))
            return _Response({"content": base64.b64encode(text.encode()).decode(), "sha": "old"})
        if method == "GET" and "/git/ref/heads/" in url:
            return _Response({"object": {"sha": "b" * 40}})
        if method == "POST" and url.endswith("/pulls"):
            return _Response({"html_url": "https://github.com/acme/edge/pull/3", "number": 3})
        return _Response({})

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    return seen


def test_the_legacy_autopilot_path_never_replaces_a_configuration_file_with_a_fragment(stack, monkeypatch):
    client, app, _github = stack
    auth = login(client, app)
    nginx_conf = "user nginx;\nevents {}\nhttp { server { listen 443 ssl; } }\n"
    seen = _legacy_github(monkeypatch, {"nginx/nginx.conf": nginx_conf})
    task_id = client.post("/autopilot/analyze", headers=auth,
                          json={"scan_result": {"host": "edge.acme.example", "port": 443, "server": "nginx"}}).json()["task_id"]

    # No path given: the snippet is proposed as a file of its own, not written over nginx/nginx.conf.
    res = client.post("/autopilot/deploy", headers=auth,
                      json={"task_id": task_id, "github_token": "ghp_legacy", "repo_full_name": "acme/edge"})
    assert res.status_code == 200, res.text
    written = [url for method, url, _ in seen if method == "PUT"]
    assert len(written) == 1 and "/contents/morrow/pq-tls/" in written[0], written
    assert not any("nginx/nginx.conf" in url for _, url, _ in seen)

    # The customer's own file named explicitly: refused before anything is created.
    seen.clear()
    refused = client.post("/autopilot/deploy", headers=auth, json={
        "task_id": task_id, "github_token": "ghp_legacy", "repo_full_name": "acme/edge", "file_path": "nginx/nginx.conf"})
    assert refused.status_code == 409, refused.text
    assert "not written by Morrow" in refused.text
    assert [method for method, _, _ in seen if method != "GET"] == []


def test_the_code_host_autopilot_path_refuses_a_file_it_did_not_write(stack):
    client, app, github = stack
    auth = login(client, app)
    ch.add_connection(ORG, "github", "github_pat_acme_0001")
    github.contents["nginx/nginx.conf"] = "user nginx;\nhttp {}\n"
    task_id = client.post("/autopilot/analyze", headers=auth,
                          json={"scan_result": {"host": "edge.acme.example", "port": 443, "server": "nginx"}}).json()["task_id"]
    refused = client.post("/autopilot/deploy", headers=auth,
                          json={"task_id": task_id, "repository": "acme/web", "file_path": "nginx/nginx.conf"})
    assert refused.status_code == 409, refused.text
    assert github.made("PUT", "/contents/") == [] and github.made("POST", "/pulls$") == []


def test_the_generated_pr_factory_workflow_can_fail_and_ships_the_script_it_runs(stack, tmp_path):
    client, app, _github = stack
    auth = login(client, app, "viewer")
    out = client.post("/airlock/remediation-pr-factory", json={"repository": "acme/web"}, headers=auth)
    assert out.status_code == 200, out.text
    artifacts = out.json()["artifacts"]
    workflow = artifacts[".github/workflows/morrow-airlock-remediation-gate.yml"]
    assert "|| true" not in workflow
    ran = re.search(r"python (\S+) pr\.diff", workflow)
    assert ran and ran.group(1) in artifacts, "the workflow runs a script the bundle does not contain"

    script = tmp_path / "gate.py"
    script.write_text(artifacts[ran.group(1)], encoding="utf-8")
    bad = tmp_path / "bad.diff"
    bad.write_text("diff --git a/keys.py b/keys.py\n--- a/keys.py\n+++ b/keys.py\n@@ -0,0 +1,2 @@\n"
                   "+from Crypto.PublicKey import RSA\n+key = RSA.generate(2048)\n", encoding="utf-8")
    good = tmp_path / "good.diff"
    good.write_text("diff --git a/readme.py b/readme.py\n--- a/readme.py\n+++ b/readme.py\n@@ -0,0 +1,1 @@\n+print('hello')\n",
                    encoding="utf-8")
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    assert subprocess.run([sys.executable, str(script), str(bad)], env=env, capture_output=True, timeout=60).returncode != 0
    assert subprocess.run([sys.executable, str(script), str(good)], env=env, capture_output=True, timeout=60).returncode == 0


def test_the_review_and_its_preview_use_the_organizations_stored_credential(stack, monkeypatch):
    """The console sends a repository and a pull request number. It has no token to send, and the
    route no longer needs one."""
    client, app, _github = stack
    auth = login(client, app, "operator")
    seen = []
    monkeypatch.setattr(app, "_gh_preview_pr", lambda **kw: seen.append(("preview", kw)) or {"ok": True, "findings": []})
    monkeypatch.setattr(app, "_gh_review_pr", lambda **kw: seen.append(("review", kw)) or {"ok": True, "conclusion": "success"})
    monkeypatch.setattr(app, "_gh_pr_head", lambda path, token, accept="": {"head": {"sha": sha(5)}})

    none_yet = client.post("/github-pr-review/preview", json={"repo": "acme/web", "pr_number": 7}, headers=auth)
    assert none_yet.status_code == 400 and "Connect a code host" in none_yet.text
    assert client.post("/github-pr-review/preview", json={"repo": "web", "pr_number": 7}, headers=auth).status_code == 400

    ch.add_connection(ORG, "github", "github_pat_acme_0001")
    preview = client.post("/github-pr-review/preview", json={"repo": "acme/web", "pr_number": 7}, headers=auth)
    assert preview.status_code == 200, preview.text
    review = client.post("/github-pr-review/review", json={"repo": "acme/web", "pr_number": 7}, headers=auth)
    assert review.status_code == 200, review.text
    assert seen[0] == ("preview", {"github_token": "github_pat_acme_0001", "owner": "acme", "repo": "web", "pr_number": 7})
    assert seen[1][1]["github_token"] == "github_pat_acme_0001" and seen[1][1]["head_sha"] == sha(5)
    assert "github_pat" not in preview.text and "github_pat" not in review.text


# ── Off until switched on ───────────────────────────────────────────────────────────────────────

def test_both_switches_start_off_and_nothing_is_read_until_an_admin_turns_watching_on(stack):
    client, app, github = stack
    auth = login(client, app)
    state = client.get("/code-watch", headers=auth).json()
    assert state["settings"]["watching"] is False and state["settings"]["changing"] is False
    assert state["settings"]["auto_classes"] == [] and state["sources"] == [] and state["repos"] == []
    assert state["merges"] is False

    source, repo = register(client, auth, watching=False, org_watching=False)
    assert repo["watching"] is False and repo["changing"] is False
    github.calls.clear()
    github.pr_files[7] = [{"filename": "keys.py", "status": "added", "patch": RSA_PATCH}]

    # Neither switch on, then only the organization's, then only the repository's: ignored each time.
    ignored = deliver(client, source["webhook_path"], source["secret"], "pull_request", pr_event())
    assert ignored.status_code == 200 and ignored.json()["code_watch"] == {"queued": False, "reason": "watching_is_off"}
    client.put("/code-watch/settings", json={"watching": True}, headers=auth)
    assert deliver(client, source["webhook_path"], source["secret"], "pull_request",
                   pr_event(head=2)).json()["code_watch"]["reason"] == "watching_is_off"
    client.put("/code-watch/settings", json={"watching": False}, headers=auth)
    client.patch(f"/code-watch/repos/{repo['id']}", json={"watching": True}, headers=auth)
    assert deliver(client, source["webhook_path"], source["secret"], "pull_request",
                   pr_event(head=3)).json()["code_watch"]["reason"] == "watching_is_off"
    assert github.calls == [] and runs(client, auth) == []

    client.put("/code-watch/settings", json={"watching": True}, headers=auth)
    accepted = deliver(client, source["webhook_path"], source["secret"], "pull_request", pr_event(head=4))
    assert accepted.json()["code_watch"]["queued"] is True
    assert len(runs(client, auth)) == 1 and github.made("POST", "/statuses/")


def test_the_switches_are_an_admins_and_every_change_is_audited(stack):
    client, app, _github = stack
    admin = login(client, app)
    operator = login(client, app, "operator")
    viewer = login(client, app, "viewer")
    for who in (operator, viewer):
        assert client.put("/code-watch/settings", json={"watching": True}, headers=who).status_code == 403
        assert client.post("/code-watch/sources", json={"kind": "connection", "ref": "x"}, headers=who).status_code == 403
        assert client.post("/code-watch/repos", json={"source_id": "x", "repository": "acme/web"}, headers=who).status_code == 403
        assert client.patch("/code-watch/repos/cwr_x", json={"changing": True}, headers=who).status_code == 403
        assert client.delete("/code-watch/repos/cwr_x", headers=who).status_code == 403
        assert client.delete("/code-watch/sources/cws_x", headers=who).status_code == 403
        assert client.post("/code-watch/sources/cws_x/rotate-secret", headers=who).status_code == 403
        assert client.get("/code-watch", headers=who).status_code == 200
        assert client.get("/code-watch/runs", headers=who).status_code == 200
        assert client.get("/code-hosts/change-requests", headers=who).status_code == 200

    assert client.put("/code-watch/settings", json={"auto_classes": ["everything"]}, headers=admin).status_code == 400
    changed = client.put("/code-watch/settings", json={"watching": True, "changing": True, "auto_classes": ["config"]}, headers=admin)
    assert changed.status_code == 200 and changed.json()["settings"]["auto_classes"] == ["config"]
    entry = audit(client, admin, "code_watch.settings_changed")[0]
    assert entry["actor_role"] == "admin" and entry["actor_id"] not in ("", "local-user")
    assert entry["details"]["before"] == {"watching": False, "changing": False, "auto_classes": []}
    assert entry["details"]["after"] == {"watching": True, "changing": True, "auto_classes": ["config"]}

    _source, repo = register(client, admin, watching=False, org_watching=False)
    client.patch(f"/code-watch/repos/{repo['id']}", json={"changing": True}, headers=admin)
    repo_entry = audit(client, admin, "code_watch.repo_changed")[0]
    assert repo_entry["details"]["before"]["changing"] is False and repo_entry["details"]["after"]["changing"] is True
    # Sending the same value again changes nothing and writes nothing.
    client.patch(f"/code-watch/repos/{repo['id']}", json={"changing": True}, headers=admin)
    assert len(audit(client, admin, "code_watch.repo_changed")) == 1


def test_a_repository_is_registered_only_with_a_credential_that_can_write_to_it(stack):
    client, app, github = stack
    auth = login(client, app)
    connection = ch.add_connection(ORG, "github", "github_pat_acme_0001")
    source = client.post("/code-watch/sources", json={"kind": "connection", "ref": connection["id"]}, headers=auth).json()["source"]
    assert source["secret"].startswith("whsec_") and source["webhook_path"] == f"/integrations/github/webhook/{source['id']}"
    listed = client.get("/code-watch", headers=auth).json()["sources"][0]
    assert "secret" not in listed and source["secret"] not in json.dumps(listed)

    # Anyone's token reads a public repository. Being able to push to it is what makes it yours.
    github.repos["torvalds/linux"] = {"id": 1, "full_name": "torvalds/linux", "default_branch": "master", "permissions": {"pull": True}}
    refused = client.post("/code-watch/repos", json={"source_id": source["id"], "repository": "torvalds/linux"}, headers=auth)
    assert refused.status_code == 400 and "cannot write" in refused.text
    missing = client.post("/code-watch/repos", json={"source_id": source["id"], "repository": "acme/nothing"}, headers=auth)
    assert missing.status_code in (400, 404)
    assert client.post("/code-watch/sources", json={"kind": "connection", "ref": "nope"}, headers=auth).status_code == 404

    rotated = client.post(f"/code-watch/sources/{source['id']}/rotate-secret", headers=auth).json()["source"]
    assert rotated["secret"] != source["secret"]
    assert deliver(client, source["webhook_path"], source["secret"], "ping", {}).status_code == 401
    assert deliver(client, source["webhook_path"], rotated["secret"], "ping", {}).status_code == 200


# ── Signatures and whose delivery it is ─────────────────────────────────────────────────────────

def test_a_source_address_accepts_only_its_own_secret(stack, monkeypatch):
    client, app, github = stack
    auth = login(client, app)
    source, _repo = register(client, auth)
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "the-server-wide-secret")
    github.calls.clear()
    path = source["webhook_path"]
    payload = pr_event()

    unsigned = client.post(path, content=json.dumps(payload), headers={"X-GitHub-Event": "pull_request", "content-type": "application/json"})
    assert unsigned.status_code == 401
    assert deliver(client, path, "wrong", "pull_request", payload).status_code == 401
    assert deliver(client, path, "the-server-wide-secret", "pull_request", payload).status_code == 401
    unknown = "/integrations/github/webhook/cws_" + "0" * 32
    for address in (unknown, "/integrations/github/webhook/not-an-id"):
        answer = deliver(client, address, source["secret"], "pull_request", payload)
        assert answer.status_code == 401 and answer.json() == unsigned.json()
    assert github.calls == [] and runs(client, auth) == []

    assert deliver(client, path, source["secret"], "ping", {"zen": "x"}).json()["event"] == "ping"
    assert deliver(client, path, source["secret"], "pull_request", payload).json()["code_watch"]["queued"] is True
    not_json = client.post(path, content=b"[1]", headers={
        "X-GitHub-Event": "push", "content-type": "application/json",
        "X-Hub-Signature-256": "sha256=" + hmac.new(source["secret"].encode(), b"[1]", hashlib.sha256).hexdigest()})
    assert not_json.status_code == 400


def test_a_delivery_acts_only_for_the_organization_the_repository_belongs_to(stack):
    client, app, github = stack
    make_org(client, OTHER, "Globex")
    acme = login(client, app)
    globex = login(client, app, org=OTHER)
    acme_source, _ = register(client, acme)
    globex_source, _ = register(client, globex, org=OTHER, repo="globex/api", token="github_pat_globex_0002")
    github.calls.clear()
    github.pr_files[7] = [{"filename": "keys.py", "status": "added", "patch": RSA_PATCH}]

    # Globex's own address and secret, naming Acme's repository: answered and ignored.
    foreign = deliver(client, globex_source["webhook_path"], globex_source["secret"], "pull_request", pr_event())
    assert foreign.status_code == 200 and foreign.json()["code_watch"] == {"queued": False, "reason": "repository_not_registered"}
    # Acme's secret does not open Globex's address.
    assert deliver(client, globex_source["webhook_path"], acme_source["secret"], "pull_request",
                   pr_event(repo="globex/api", repo_id=202)).status_code == 401
    assert github.calls == []
    assert runs(client, acme) == [] and runs(client, globex) == []

    # Each organization's delivery is read with that organization's stored token and nobody else's.
    assert deliver(client, acme_source["webhook_path"], acme_source["secret"], "pull_request", pr_event()).json()["code_watch"]["queued"]
    assert {c["token"] for c in github.calls} == {"Bearer github_pat_acme_0001"}
    github.calls.clear()
    assert deliver(client, globex_source["webhook_path"], globex_source["secret"], "pull_request",
                   pr_event(repo="globex/api", repo_id=202)).json()["code_watch"]["queued"]
    assert {c["token"] for c in github.calls} == {"Bearer github_pat_globex_0002"}
    assert [r["repository"] for r in runs(client, acme)] == ["acme/web"]
    assert [r["repository"] for r in runs(client, globex)] == ["globex/api"]
    assert client.get(f"/code-watch/runs/{runs(client, acme)[0]['id']}", headers=globex).status_code == 404


def _app_credential(monkeypatch, installations):
    """A GitHub App credential in each organization's vault; ``installations`` maps org -> installation id."""
    import integrations.github_app as github_app
    import vault_db
    from db import current_organization_id

    monkeypatch.setattr(vault_db, "get_credential",
                        lambda cred_id, reveal=False: {"id": cred_id, "provider": "github_app", "name": "Morrow App"}
                        if current_organization_id() in installations else None)

    def resolve(cred_id, repo):
        org = current_organization_id()
        return {"ok": True, "token": f"ghs_installation_{org}", "credential_provider": "github_app",
                "installation_id": installations[org]}

    monkeypatch.setattr(github_app, "resolve_github_repo_token", resolve)


def _register_app(client, auth):
    source = client.post("/code-watch/sources", json={"kind": "vault", "ref": "7"}, headers=auth).json()["source"]
    added = client.post("/code-watch/repos", json={"source_id": source["id"], "repository": "acme/web", "watching": True}, headers=auth)
    assert added.status_code == 200, added.text
    assert added.json()["repo"]["github_app"] is True
    client.put("/code-watch/settings", json={"watching": True}, headers=auth)
    return source


def test_the_server_wide_address_acts_only_for_the_one_organization_behind_an_app_installation(stack, monkeypatch):
    client, app, github = stack
    make_org(client, OTHER, "Globex")
    acme = login(client, app)
    globex = login(client, app, org=OTHER)
    _app_credential(monkeypatch, {ORG: 555, OTHER: 555})
    _register_app(client, acme)
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "server-secret")
    github.calls.clear()
    github.pr_files[7] = [{"filename": "keys.py", "status": "added", "patch": RSA_PATCH}]
    hook = "/integrations/github/webhook"

    # No installation id, or an installation nobody registered this repository through: the existing
    # answer, nothing about watching in it, nothing read.
    plain = deliver(client, hook, "server-secret", "pull_request", pr_event())
    assert plain.status_code == 200 and "code_watch" not in plain.json()
    other_installation = deliver(client, hook, "server-secret", "pull_request", pr_event(installation=999))
    assert "code_watch" not in other_installation.json()
    assert deliver(client, hook, "server-secret", "push", push_event()).json()["reason"] == "unsupported_event"
    assert github.calls == []

    accepted = deliver(client, hook, "server-secret", "pull_request", pr_event(installation=555))
    assert accepted.json()["code_watch"]["queued"] is True
    assert {c["token"] for c in github.calls} == {f"Bearer ghs_installation_{ORG}"}
    check = github.made("POST", "/check-runs$")
    assert len(check) == 1 and check[0]["body"]["head_sha"] == sha(1) and check[0]["body"]["name"] == cw.CHECK_NAME
    assert check[0]["body"]["conclusion"] == "neutral"         # advisory unless the repository says otherwise
    assert check[0]["body"]["output"]["annotations"][0]["path"] == "keys.py"
    assert github.made("POST", "/statuses/") == []
    run = runs(client, acme)[0]
    assert run["reported_as"] == "check_run" and run["findings_total"] >= 1

    # The same commit pushed to the default branch: the commit keeps its one check, updated.
    github.compare = [{"filename": "keys.py", "status": "added", "patch": RSA_PATCH}]
    again = deliver(client, hook, "server-secret", "push", push_event(after=1, installation=555))
    assert again.json()["code_watch"]["queued"] is True
    assert len(github.made("POST", "/check-runs$")) == 1 and len(github.made("PATCH", f"/check-runs/{run['check_run_id']}$")) == 1

    # A second organization claims the same repository through the same installation: now it is not
    # verifiable whose delivery this is, so it is answered and ignored.
    _register_app(client, globex)
    github.calls.clear()
    ambiguous = deliver(client, hook, "server-secret", "pull_request", pr_event(head=5, installation=555))
    assert ambiguous.status_code == 200 and "code_watch" not in ambiguous.json()
    assert github.calls == []


# ── What a watched change gets back ─────────────────────────────────────────────────────────────

def test_one_check_per_commit_and_one_comment_per_pull_request_updated_in_place(stack):
    client, app, github = stack
    auth = login(client, app)
    source, _repo = register(client, auth)
    github.calls.clear()
    github.pr_files[7] = [{"filename": "src/keys.py", "status": "added", "patch": RSA_PATCH},
                          {"filename": "README.md", "status": "modified", "patch": "@@ -1 +1 @@\n+RSA.generate(2048)\n"}]
    path, secret = source["webhook_path"], source["secret"]

    first = deliver(client, path, secret, "pull_request", pr_event(head=1), delivery="d-1")
    assert first.json()["code_watch"]["queued"] is True and first.json()["code_watch"]["runs_on"] == "server"
    status = github.made("POST", f"/statuses/{sha(1)}$")
    assert len(status) == 1 and status[0]["body"]["context"] == cw.STATUS_CONTEXT and status[0]["body"]["state"] == "success"
    assert github.made("POST", "/check-runs$") == []                 # a personal token cannot create a Check Run
    comments = github.made("POST", "/issues/7/comments$")
    assert len(comments) == 1 and cw.COMMENT_MARKER in comments[0]["body"]["body"]
    text = comments[0]["body"]["body"]
    assert "`src/keys.py:2`" in text and "Replace it:" in text and "ML-KEM" in text
    assert "advisory" in text and "does not rewrite application code" in text

    run = client.get(f"/code-watch/runs/{runs(client, auth)[0]['id']}", headers=auth).json()["run"]
    assert run["status"] == "completed" and run["conclusion"] == "neutral" and run["reported_as"] == "commit_status"
    assert run["files_scanned"] == 1 and run["findings_total"] == len(run["findings"]) >= 1
    for finding in run["findings"]:
        assert finding["file"] == "src/keys.py" and finding["description"] and finding["fix"]
        assert finding["automatic"] is False and "application code" in finding["why_not_automatic"]
        assert "line_content" not in finding                         # the customer's line is not kept

    # The same delivery again, and the same commit under a new delivery id: nothing happens twice.
    github.calls.clear()
    assert deliver(client, path, secret, "pull_request", pr_event(head=1), delivery="d-1").json()["code_watch"]["reason"] == "duplicate_delivery"
    assert deliver(client, path, secret, "pull_request", pr_event(head=1, action="reopened"),
                   delivery="d-2").json()["code_watch"]["reason"] == "commit_already_scanned"
    assert github.calls == [] and len(runs(client, auth)) == 1

    # A new push: a status on the new commit, and the one comment edited, not a second comment.
    github.pr_files[7] = [{"filename": "src/keys.py", "status": "modified", "patch": CLEAN_PATCH}]
    deliver(client, path, secret, "pull_request", pr_event(head=2, action="synchronize"), delivery="d-3")
    assert len(github.made("POST", f"/statuses/{sha(2)}$")) == 1
    assert github.made("POST", "/issues/7/comments$") == []
    edited = github.made("PATCH", r"/issues/comments/\d+$")
    assert len(edited) == 1 and "No quantum-vulnerable cryptography" in edited[0]["body"]["body"]
    deliver(client, path, secret, "pull_request", pr_event(head=3, action="synchronize"), delivery="d-4")
    assert github.made("POST", "/issues/7/comments$") == [] and len(github.made("PATCH", r"/issues/comments/\d+$")) == 2

    # A pull request that never had a finding gets a status and no comment at all.
    github.pr_files[8] = [{"filename": "src/app.py", "status": "added", "patch": CLEAN_PATCH}]
    deliver(client, path, secret, "pull_request", pr_event(number=8, head=4), delivery="d-5")
    assert github.made("POST", "/issues/8/comments$") == [] and len(github.made("POST", f"/statuses/{sha(4)}$")) == 1


def test_a_blocking_repository_fails_the_check_and_other_pushes_are_filtered(stack):
    client, app, github = stack
    auth = login(client, app)
    source, repo = register(client, auth, block=True)
    github.calls.clear()
    github.compare = [{"filename": "keys.py", "status": "added", "patch": RSA_PATCH}]
    path, secret = source["webhook_path"], source["secret"]

    assert deliver(client, path, secret, "push", push_event(ref="refs/heads/feature")).json()["code_watch"]["reason"] == "not_the_default_branch"
    assert deliver(client, path, secret, "push", push_event(ref="refs/tags/v1")).json()["code_watch"]["reason"] == "not_a_watched_event"
    assert deliver(client, path, secret, "issues", {"action": "opened"}).json()["code_watch"]["reason"] == "not_a_watched_event"
    assert deliver(client, path, secret, "pull_request", pr_event(action="labeled")).json()["code_watch"]["reason"] == "not_a_watched_event"
    assert github.calls == []

    pushed = deliver(client, path, secret, "push", push_event(after=1, before=9))
    assert pushed.json()["code_watch"]["queued"] is True
    assert github.made("GET", f"/compare/{sha(9)}\\.\\.\\.{sha(1)}$")
    status = github.made("POST", f"/statuses/{sha(1)}$")
    assert len(status) == 1 and status[0]["body"]["state"] == "failure"
    assert github.made("POST", "/comments$") == []                   # a push has no pull request to comment on
    assert runs(client, auth)[0]["conclusion"] == "failure" and runs(client, auth)[0]["kind"] == "push"
    assert repo["block_on_findings"] is True


def test_content_from_a_pull_request_is_only_read_and_cannot_write_into_the_comment(stack):
    client, app, github = stack
    auth = login(client, app)
    source, _repo = register(client, auth)
    github.calls.clear()
    hostile_name = "src/[x](https://evil.example)@octocat <b>`tick`.py"
    hostile_line = ("@@ -0,0 +1,2 @@\n+from Crypto.PublicKey import RSA  # @everyone <script>alert(1)</script> [y](https://evil.example/2)\n"
                    "+key = RSA.generate(2048)  # ![img](https://evil.example/pixel.png)\n")
    github.pr_files[7] = [{"filename": hostile_name, "status": "added", "patch": hostile_line}]

    out = deliver(client, source["webhook_path"], source["secret"], "pull_request", pr_event(fork=True))
    assert out.json()["code_watch"]["queued"] is True
    body = github.made("POST", "/issues/7/comments$")[0]["body"]["body"]
    # Nothing from the changed lines is in the comment at all.
    for fragment in ("@everyone", "<script>", "evil.example/2", "pixel.png"):
        assert fragment not in body
    # The file name is there, inside a code span and nowhere else, with its backticks taken out.
    outside_code = re.sub(r"`[^`]*`", "", body)
    assert "evil.example" in body and "evil.example" not in outside_code
    assert "@octocat" not in outside_code and "<b>" not in outside_code

    run = client.get(f"/code-watch/runs/{runs(client, auth)[0]['id']}", headers=auth).json()["run"]
    assert run["from_fork"] is True and run["findings_total"] >= 1
    assert "@everyone" not in json.dumps(run) and "<script>" not in json.dumps(run)
    # Read as text from the host's list of changed files: nothing is cloned, downloaded or checked out.
    assert {(c["method"], re.sub(r"/[0-9a-f]{40}$|/\d+", "/N", c["path"])) for c in github.calls} == {
        ("GET", "/repos/acme/web/pulls/N/files"), ("POST", "/repos/acme/web/statuses/N"),
        ("POST", "/repos/acme/web/issues/N/comments")}


def test_a_large_change_is_read_up_to_the_limits_and_says_so(stack, monkeypatch):
    client, app, github = stack
    auth = login(client, app)
    source, _repo = register(client, auth)
    monkeypatch.setenv("MORROW_CODE_WATCH_MAX_FILES", "2")
    github.pr_files[7] = ([{"filename": f"docs/page{i}.md", "status": "added", "patch": "@@ -0,0 +1 @@\n+words\n"} for i in range(5)]
                          + [{"filename": f"src/k{i}.py", "status": "added", "patch": RSA_PATCH} for i in range(5)])
    deliver(client, source["webhook_path"], source["secret"], "pull_request", pr_event(head=1))
    run = runs(client, auth)[0]
    assert run["files_scanned"] == 2 and run["truncated"] is True
    assert "only part of it was read" in github.made("POST", "/issues/7/comments$")[0]["body"]["body"]

    monkeypatch.setenv("MORROW_CODE_WATCH_MAX_FILES", "300")
    monkeypatch.setenv("MORROW_CODE_WATCH_MAX_DIFF_BYTES", "10000")
    big = "@@ -0,0 +1,400 @@\n" + "".join(f"+value_{i} = {i}  # padding padding padding\n" for i in range(400))
    github.pr_files[8] = [{"filename": "src/a.py", "status": "added", "patch": RSA_PATCH},
                          {"filename": "src/big.py", "status": "added", "patch": big},
                          {"filename": "src/c.py", "status": "added", "patch": RSA_PATCH}]
    deliver(client, source["webhook_path"], source["secret"], "pull_request", pr_event(number=8, head=2))
    limited = next(r for r in runs(client, auth) if r["pr_number"] == 8)
    assert limited["files_scanned"] == 1 and limited["truncated"] is True


def test_an_hourly_ceiling_stops_a_flood_and_says_so_once(stack, monkeypatch):
    client, app, github = stack
    auth = login(client, app)
    source, _repo = register(client, auth)
    monkeypatch.setenv("MORROW_CODE_WATCH_MAX_RUNS_PER_HOUR", "2")
    github.pr_files[7] = [{"filename": "a.py", "status": "added", "patch": CLEAN_PATCH}]
    outcomes = [deliver(client, source["webhook_path"], source["secret"], "pull_request",
                        pr_event(head=n, action="synchronize")).json()["code_watch"] for n in range(1, 6)]
    assert [o["queued"] for o in outcomes] == [True, True, False, False, False]
    assert {o.get("reason") for o in outcomes[2:]} == {"hourly_ceiling"}
    stored = runs(client, auth)
    assert len([r for r in stored if r["kind"] == "pull_request"]) == 2
    ceiling = [r for r in stored if r["kind"] == "ceiling"]
    assert len(ceiling) == 1 and ceiling[0]["status"] == "skipped" and "within an hour" in ceiling[0]["detail"]
    assert len(github.made("POST", "/statuses/")) == 2


def test_a_failure_is_stored_and_is_not_tried_again(stack):
    client, app, github = stack
    auth = login(client, app)
    source, _repo = register(client, auth)
    github.calls.clear()
    github.fail.append(("GET", r"/pulls/7/files$"))
    out = deliver(client, source["webhook_path"], source["secret"], "pull_request", pr_event(), delivery="d-1")
    assert out.status_code == 200 and out.json()["code_watch"]["queued"] is True
    failed = runs(client, auth)[0]
    assert failed["status"] == "failed" and "boom" in failed["detail"]
    assert len(github.calls) == 1

    # The same run is not picked up again, by a redelivery or by a second worker.
    assert cw.process_run(failed["id"], ORG) == {"ok": True, "already": True, "status": "failed"}
    assert deliver(client, source["webhook_path"], source["secret"], "pull_request", pr_event(), delivery="d-1").json()["code_watch"]["queued"] is False
    assert len(github.calls) == 1


def test_with_a_broker_the_work_goes_to_a_worker_and_runs_once(stack, monkeypatch):
    import tasks

    client, app, github = stack
    auth = login(client, app)
    source, _repo = register(client, auth)
    github.calls.clear()
    github.pr_files[7] = [{"filename": "keys.py", "status": "added", "patch": RSA_PATCH}]
    sent = []
    monkeypatch.setattr(app, "_broker_reachable", lambda *a, **k: True)
    monkeypatch.setattr(tasks.code_watch_run_task, "delay", lambda *args: sent.append(args))

    out = deliver(client, source["webhook_path"], source["secret"], "pull_request", pr_event()).json()["code_watch"]
    assert out["runs_on"] == "worker" and sent == [(out["run_id"], ORG)]
    assert github.calls == [] and runs(client, auth)[0]["status"] == "queued"   # the webhook answered; nothing was read yet

    done = tasks.code_watch_run_task(out["run_id"], ORG)
    assert done["status"] == "completed" and len(github.made("POST", "/statuses/")) == 1
    assert tasks.code_watch_run_task(out["run_id"], ORG)["already"] is True
    assert len(github.made("POST", "/statuses/")) == 1
    assert "code-auto-tick-every-5m" in tasks.celery_app.conf.beat_schedule


def test_a_change_accepted_and_never_read_is_shown_as_failed_not_run_late(stack):
    client, app, github = stack
    auth = login(client, app)
    source, repo = register(client, auth)
    outcome = None
    with cw.org_context(ORG):
        outcome = cw.accept_delivery(ORG, "pull_request", "d-9", pr_event(), source_id=source["id"])
    assert outcome["queued"] is True
    from db_feature_store import feature_conn

    with feature_conn() as conn:
        conn.execute("UPDATE code_watch_runs SET created_at = '2020-01-01T00:00:00Z' WHERE id = ?", (outcome["run_id"],))
        conn.commit()
    github.calls.clear()
    listed = runs(client, auth)[0]
    assert listed["status"] == "failed" and "not read late" in listed["detail"]
    assert cw.process_run(outcome["run_id"], ORG)["already"] is True and github.calls == []
    assert repo["watching"] is True


# ── Changing: the requests Morrow opens by itself ───────────────────────────────────────────────

BEFORE = "tls:\n  groups: x25519\n"
AFTER = "tls:\n  groups: X25519MLKEM768:x25519\n"


def remediation(file_path="deploy/tls.yaml", after=AFTER, status="approved", validated=True, asset="edge.acme.example:443",
                vulnerability="Classical key exchange only", git_ref="main", **extra):
    from db import create_remediation, create_validation_job, update_remediation_status, update_validation_job, upsert_repository

    with cw.org_context(ORG):
        repo = upsert_repository("acme/web", "https://github.com/acme/web")
        row = create_remediation(asset, int(repo["id"]), file_path, vulnerability, "see content",
                                 original_content=BEFORE, suggested_content=after, status="pending", **extra)
        if status != "pending":
            row = update_remediation_status(int(row["id"]), status)
        job = None
        if validated:
            job = create_validation_job(remediation_id=int(row["id"]), status="queued")
            job = update_validation_job(int(job["id"]), status="passed", git_ref=git_ref, exit_code=0,
                                        details={"git_ref": git_ref}, finished=True)
    return row, job


def allow_changing(client, auth, classes=("config", "drift"), repo_changing=True):
    source, repo = register(client, auth, changing=repo_changing)
    assert client.put("/code-watch/settings", json={"changing": True, "auto_classes": list(classes)}, headers=auth).status_code == 200
    return source, repo


def validated(row, job):
    with cw.org_context(ORG):
        return auto.after_validation(int(row["id"]), job)


def current(row):
    from db import get_remediation

    with cw.org_context(ORG):
        return get_remediation(int(row["id"]))


def change_requests(client, auth, **params):
    query = "&".join(f"{k}={v}" for k, v in params.items())
    return client.get("/code-hosts/change-requests" + ("?" + query if query else ""), headers=auth).json()["change_requests"]


def test_nothing_is_opened_until_changing_is_switched_on_for_the_organization_the_class_and_the_repository(stack):
    client, app, github = stack
    auth = login(client, app)
    source, repo = register(client, auth)
    github.contents["deploy/tls.yaml"] = BEFORE
    row, job = remediation()
    github.calls.clear()

    assert validated(row, job)["reason"] == "changing_is_off"                       # nothing switched on
    client.put("/code-watch/settings", json={"changing": True}, headers=auth)
    assert validated(row, job)["reason"] == "changing_is_off"                       # no class allowed
    client.put("/code-watch/settings", json={"auto_classes": ["drift", "rollout"]}, headers=auth)
    assert validated(row, job)["reason"] == "changing_is_off"                       # another class
    client.put("/code-watch/settings", json={"auto_classes": ["config"]}, headers=auth)
    assert validated(row, job)["reason"] == "repository_changing_is_off"            # the repository's switch
    assert github.calls == [] and change_requests(client, auth) == []
    assert current(row)["status"] == "approved" and not current(row)["pr_url"]

    # Watching alone never opens anything either.
    client.patch(f"/code-watch/repos/{repo['id']}", json={"changing": True}, headers=auth)
    client.put("/code-watch/settings", json={"changing": False}, headers=auth)
    assert validated(row, job)["reason"] == "changing_is_off" and github.calls == []
    assert source["id"]


def test_a_validated_configuration_fix_opens_its_pull_request_without_the_button(stack):
    client, app, github = stack
    auth = login(client, app)
    allow_changing(client, auth)
    github.contents["deploy/tls.yaml"] = BEFORE
    row, job = remediation()
    github.calls.clear()

    out = validated(row, job)
    assert out["opened"] is True, out
    ref = github.made("POST", "/git/refs$")[0]["body"]["ref"]
    assert ref.startswith(f"refs/heads/morrow-auto/remediation-{int(row['id'])}-")
    put = github.made("PUT", "/contents/deploy/tls.yaml$")[0]["body"]
    assert base64.b64decode(put["content"]).decode() == AFTER
    pull = github.made("POST", "/pulls$")[0]["body"]
    assert pull["base"] == "main" and "by itself" in pull["body"] and "does not merge" in pull["body"]
    assert {c["token"] for c in github.calls} == {"Bearer github_pat_acme_0001"}       # the organization's stored token
    assert not [c for c in github.calls if "merge" in c["path"]]                        # a person merges

    after = current(row)
    assert after["status"] == "pr_created" and after["pr_url"] == out["url"] and after["pr_branch"].startswith("morrow-auto/")
    listed = change_requests(client, auth)
    assert len(listed) == 1
    assert listed[0]["automatic"] is True and listed[0]["state"] == "open" and listed[0]["actor"] == "morrow:automatic"
    assert listed[0]["source"] == "remediation" and listed[0]["source_id"] == str(row["id"]) and listed[0]["url"] == out["url"]
    entry = audit(client, auth, "remediation.auto_request_opened")[0]
    assert entry["actor_id"] == "morrow:automatic" and entry["actor_role"] == "system"
    assert entry["details"]["automatic"] is True and entry["details"]["pr_url"] == out["url"]

    # Asked again (a second validation, a retry of the task): nothing is opened twice.
    github.calls.clear()
    assert validated(row, job)["opened"] is False and github.calls == []
    # A second remediation written for the same finding does not get a second request either.
    twin, twin_job = remediation()
    again = validated(twin, twin_job)
    assert again["opened"] is False and github.made("POST", "/pulls$") == []
    assert len(change_requests(client, auth, state="open")) == 1


def test_the_validation_job_itself_opens_the_request_when_it_passes(stack, monkeypatch):
    import remediation_validation

    client, app, github = stack
    auth = login(client, app)
    allow_changing(client, auth)
    github.contents["deploy/tls.yaml"] = BEFORE
    row, _ = remediation(validated=False)
    github.calls.clear()
    monkeypatch.setattr(remediation_validation, "resolve_github_repo_token", lambda cred, repo: {"ok": True, "token": "validator-token"})
    monkeypatch.setattr(remediation_validation, "_repo_default_branch", lambda owner, repo, token: "main")
    monkeypatch.setattr(remediation_validation, "_download_repo_archive", lambda owner, repo, ref, token, tmp: tmp)

    res = client.post(f"/remediations/{int(row['id'])}/validate", headers=auth,
                      json={"github_credential_id": 1, "async_mode": False})
    assert res.status_code == 200 and res.json()["validation"]["status"] == "passed", res.text
    assert len(github.made("POST", "/pulls$")) == 1
    assert current(row)["status"] == "pr_created"
    assert change_requests(client, auth)[0]["automatic"] is True


def test_application_code_stays_a_finding_and_the_reason_is_written_down_once(stack):
    client, app, github = stack
    auth = login(client, app)
    allow_changing(client, auth)
    github.contents["src/crypto.py"] = "import rsa\n"
    row, job = remediation(file_path="src/crypto.py", after="import oqs\n")
    github.calls.clear()

    out = validated(row, job)
    assert out["opened"] is False and out["reason"] == "gate" and "does not rewrite application code" in out["detail"]
    validated(row, job)
    assert github.calls == []
    listed = change_requests(client, auth)
    assert len(listed) == 1 and listed[0]["state"] == "skipped" and listed[0]["automatic"] is True
    assert "application code" in listed[0]["detail"] and current(row)["status"] == "approved"
    # The rule the queue has always stated is still what it states.
    from services.remediation_workflow import remediation_next_action

    assert "Do not auto-rewrite complex app crypto blindly" in remediation_next_action(
        {"status": "candidate", "origin_kind": "repo_crypto_discovery", "file_path": "src/crypto.py"})


def test_every_gate_the_button_has_still_applies(stack, monkeypatch):
    client, app, github = stack
    auth = login(client, app)
    allow_changing(client, auth)
    github.contents["deploy/tls.yaml"] = BEFORE
    github.contents["deploy/other.yaml"] = BEFORE
    github.contents["deploy/iam.yaml"] = BEFORE
    github.calls.clear()

    not_approved, job = remediation(status="pending", asset="a.acme.example:443")
    assert "approved" in validated(not_approved, job)["detail"]
    unvalidated, _ = remediation(validated=False, asset="b.acme.example:443")
    assert "validation" in validated(unvalidated, None)["detail"]
    other_ref, job = remediation(git_ref="release-1", asset="c.acme.example:443")
    assert "not the default branch" in validated(other_ref, job)["detail"]
    touches_iam, job = remediation(file_path="deploy/iam.yaml", asset="d.acme.example:443",
                                   after=BEFORE + "role: aws_iam_role.admin\n")
    refused = validated(touches_iam, job)
    assert refused["opened"] is False and "IAM" in refused["detail"]
    assert github.made("POST", "/pulls$") == [] and github.made("PUT", "/contents/") == []

    # The tenant's kill switch for opening pull requests stops the automatic ones too. (Setting a
    # flag used to end in an error on SQLite after storing it: the row was read without column names.)
    stored = app._upsert_platform_feature_flag(ORG, app.PlatformFeatureFlagRequest(flag_key="github_pr_creation", enabled=False, reason="test"))
    assert stored["flag_key"] == "github_pr_creation" and stored["enabled"] is False
    flagged, job = remediation(file_path="deploy/other.yaml", asset="e.acme.example:443")
    assert "github_pr_creation" in validated(flagged, job)["detail"]
    app._upsert_platform_feature_flag(ORG, app.PlatformFeatureFlagRequest(flag_key="github_pr_creation", enabled=True, reason="test"))

    # The hourly ceiling: the first is opened, the next stays for a person.
    monkeypatch.setenv("MORROW_CODE_AUTO_MAX_REQUESTS_PER_HOUR", "1")
    assert validated(flagged, job)["opened"] is True
    capped, job = remediation(asset="f.acme.example:443")
    assert "within the hour" in validated(capped, job)["detail"]
    assert len(github.made("POST", "/pulls$")) == 1
    reasons = [r["detail"] for r in change_requests(client, auth, state="skipped")]
    assert len(reasons) >= 5 and all(reasons)


def test_a_request_that_fails_to_open_is_stored_and_not_tried_again(stack):
    client, app, github = stack
    auth = login(client, app)
    allow_changing(client, auth)
    github.contents["deploy/tls.yaml"] = BEFORE
    row, job = remediation()
    github.calls.clear()
    github.fail.append(("POST", r"/pulls$"))

    out = validated(row, job)
    assert out["opened"] is False and out["reason"] == "failed" and "boom" in out["detail"]
    failed = change_requests(client, auth)
    assert len(failed) == 1 and failed[0]["state"] == "failed" and "boom" in failed[0]["detail"]
    assert current(row)["status"] == "approved" and not current(row)["pr_url"]
    entry = audit(client, auth, "remediation.auto_request_failed")[0]
    assert entry["actor_id"] == "morrow:automatic" and entry["decision"] == "deny"

    github.fail.clear()
    calls_so_far = len(github.calls)
    assert validated(row, job)["reason"] == "already_requested"
    assert len(github.calls) == calls_so_far and len(change_requests(client, auth)) == 1


def test_a_drifted_fix_gets_its_restoring_request_once(stack, monkeypatch):
    import remediation_drift
    from db import list_remediations, update_remediation_status

    client, app, github = stack
    auth = login(client, app)
    allow_changing(client, auth)
    parent, _job = remediation()
    with cw.org_context(ORG):
        update_remediation_status(int(parent["id"]), "merged")
    drifted = "tls:\n  groups: x25519\n  # someone put the old line back\n"
    github.contents["deploy/tls.yaml"] = drifted
    monkeypatch.setattr(remediation_drift, "_resolve_repo_token", lambda repo, preferred_credential_id=0: (1, "drift-token"))
    monkeypatch.setattr(remediation_drift, "_github_get_file", lambda owner, repo, path, ref, token: {"ok": True, "content": drifted, "sha": "x"})
    github.calls.clear()

    with cw.org_context(ORG):
        result = remediation_drift.check_remediation_drift(int(parent["id"]))
        followups = list_remediations(parent_remediation_id=int(parent["id"]), origin_kind="drift_followup")
    assert result["drift_status"] == "drifted" and len(followups) == 1
    assert followups[0]["status"] == "pr_created" and followups[0]["pr_branch"].startswith("morrow-auto/remediation-")
    put = github.made("PUT", "/contents/deploy/tls.yaml$")[0]["body"]
    assert base64.b64decode(put["content"]).decode() == AFTER              # the validated content, put back
    assert "undone" in github.made("POST", "/pulls$")[0]["body"]["body"]

    # The drift check runs every five minutes. The follow-up keeps its one request.
    with cw.org_context(ORG):
        remediation_drift.check_remediation_drift(int(parent["id"]))
        remediation_drift.check_remediation_drift(int(parent["id"]))
    assert len(github.made("POST", "/pulls$")) == 1
    opened = change_requests(client, auth, automatic="true", state="open")
    assert len(opened) == 1 and opened[0]["source_id"] == str(followups[0]["id"])


def test_the_drift_class_is_its_own_permission(stack, monkeypatch):
    import remediation_drift
    from db import list_remediations, update_remediation_status

    client, app, github = stack
    auth = login(client, app)
    allow_changing(client, auth, classes=("config",))
    parent, _job = remediation()
    with cw.org_context(ORG):
        update_remediation_status(int(parent["id"]), "merged")
    monkeypatch.setattr(remediation_drift, "_resolve_repo_token", lambda repo, preferred_credential_id=0: (1, "drift-token"))
    monkeypatch.setattr(remediation_drift, "_github_get_file", lambda owner, repo, path, ref, token: {"ok": True, "content": BEFORE, "sha": "x"})
    github.calls.clear()
    with cw.org_context(ORG):
        remediation_drift.check_remediation_drift(int(parent["id"]))
        followups = list_remediations(parent_remediation_id=int(parent["id"]), origin_kind="drift_followup")
    assert followups[0]["status"] == "pending" and github.calls == []


def test_the_webhook_keeps_the_list_of_change_requests_in_step(stack):
    client, app, github = stack
    auth = login(client, app)
    source, _repo = allow_changing(client, auth)
    github.contents["deploy/tls.yaml"] = BEFORE
    row, job = remediation()
    url = validated(row, job)["url"]
    number = int(url.rsplit("/", 1)[1])

    closed = pr_event(number=number, action="closed")
    closed["pull_request"]["html_url"] = url
    assert deliver(client, source["webhook_path"], source["secret"], "pull_request", closed).status_code == 200
    assert change_requests(client, auth)[0]["state"] == "closed" and current(row)["status"] == "pr_closed"

    # Closed by a person: Morrow does not open it again by itself.
    github.calls.clear()
    assert validated(row, job)["opened"] is False and github.made("POST", "/pulls$") == []

    merged = pr_event(number=number, action="closed", merged=True)
    merged["pull_request"]["html_url"] = url
    merged["pull_request"]["merged_at"] = "2026-12-27T10:00:00Z"
    deliver(client, source["webhook_path"], source["secret"], "pull_request", merged)
    assert change_requests(client, auth)[0]["state"] == "merged" and current(row)["status"] == "merged"


def test_requests_a_person_opens_are_on_the_list_too(stack):
    client, app, github = stack
    admin = login(client, app)
    viewer = login(client, app, "viewer")
    ch.add_connection(ORG, "github", "github_pat_acme_0001")
    opened = client.post("/code-hosts/change-requests", headers=admin, json={
        "repository": "acme/web", "files": {"nginx/conf.d/tls.conf": "ssl_ecdh_curve X25519MLKEM768:X25519;\n"},
        "title": "Enable hybrid key exchange"})
    assert opened.status_code == 200, opened.text
    assert opened.json()["branch"].startswith("morrow/")                  # not the automatic prefix
    listed = change_requests(client, viewer)
    assert len(listed) == 1 and listed[0]["automatic"] is False and listed[0]["source"] == "manual"
    assert listed[0]["url"] == opened.json()["url"] and listed[0]["state"] == "open"
    assert listed[0]["actor"] not in ("", "morrow:automatic")             # the person who asked
    assert change_requests(client, viewer, automatic="true") == []
    assert "token" not in json.dumps(listed) and "github_pat" not in json.dumps(listed)


def test_the_scheduled_pass_visits_only_organizations_that_switched_changing_on(stack, monkeypatch):
    import tasks
    from services import crypto_switch, pq_rollout

    client, app, github = stack
    auth = login(client, app)
    seen = {"evaluate": [], "refresh": []}
    rollouts = [{"id": "r-auto", "status": "in_progress", "mode": "automatic", "dry_run": False, "repository": "acme/web"},
                {"id": "r-manual", "status": "in_progress", "mode": "manual", "dry_run": False, "repository": "acme/web"},
                {"id": "r-done", "status": "completed", "mode": "automatic", "dry_run": False, "repository": "acme/web"}]
    incidents = [{"id": "i-live", "status": "executing", "dry_run": False},
                 {"id": "i-dry", "status": "approved", "dry_run": True},
                 {"id": "i-planned", "status": "planned", "dry_run": False}]
    monkeypatch.setattr(pq_rollout, "list_rollouts", lambda org_id: rollouts)
    monkeypatch.setattr(pq_rollout, "evaluate", lambda org_id, rollout_id, actor, **kw:
                        seen["evaluate"].append((org_id, rollout_id, actor)) or {"tick": {"result": "soaking"}})
    monkeypatch.setattr(crypto_switch, "list_incidents", lambda org_id: incidents)
    monkeypatch.setattr(crypto_switch, "refresh_incident", lambda org_id, incident_id, actor, **kw:
                        seen["refresh"].append((org_id, incident_id, actor, kw["request_rescan"])) or {"status": "executing", "refresh_changes": []})

    assert tasks.code_auto_tick_task()["organizations"] == 0 and seen == {"evaluate": [], "refresh": []}
    client.put("/code-watch/settings", json={"changing": True}, headers=auth)
    assert auto.tick()["organizations"] == 1 and seen == {"evaluate": [], "refresh": []}     # no class allowed yet

    client.put("/code-watch/settings", json={"auto_classes": ["rollout", "crypto_switch"]}, headers=auth)
    out = auto.tick()
    assert out["rollouts"] == 1 and out["incidents"] == 1
    assert seen["evaluate"] == [(ORG, "r-auto", {"actor_id": "morrow:automatic", "actor_role": "system"})]
    assert [(o, i, a) for o, i, a, _ in seen["refresh"]] == [(ORG, "i-live", {"actor_id": "morrow:automatic", "actor_role": "system"})]
    assert seen["refresh"][0][3] is auto.RESCAN and callable(auto.RESCAN)
    last = client.get("/code-watch", headers=auth).json()["settings"]["last_tick"]
    assert last["rollouts"] == [{"id": "r-auto", "result": "soaking"}] and last["incidents"][0]["id"] == "i-live"

    # A registered repository whose own switch is off is left alone, and so is everything when the
    # tenant's pull-request flag is off.
    _source, repo = register(client, auth, changing=False)
    seen["evaluate"].clear()
    auto.tick()
    assert seen["evaluate"] == []
    assert "switched off for this repository" in client.get("/code-watch", headers=auth).json()["settings"]["last_tick"]["rollouts"][0]["skipped"]
    client.patch(f"/code-watch/repos/{repo['id']}", json={"changing": True}, headers=auth)
    app._upsert_platform_feature_flag(ORG, app.PlatformFeatureFlagRequest(flag_key="github_pr_creation", enabled=False, reason="test"))
    auto.tick()
    assert seen["evaluate"] == []
    assert github.made("POST", "/pulls$") == []


def test_an_automatic_rollout_stage_is_marked_automatic_on_the_list(stack):
    client, app, _github = stack
    auth = login(client, app)
    ch.add_connection(ORG, "github", "github_pat_acme_0001")
    from services import pq_rollout

    with pq_rollout._origin("pqr_1", {"actor_id": "morrow:automatic", "actor_role": "system"}, True):
        opened = ch.open_change_request(ORG, "acme/web", {"deploy/weights.yaml": "weight: 10\n"}, "Post-quantum rollout edge: 10%")
    assert opened["branch"].startswith("morrow-auto/")
    listed = change_requests(client, auth)[0]
    assert listed["automatic"] is True and listed["source"] == "pq_rollout" and listed["source_id"] == "pqr_1"


def test_nothing_in_watching_or_changing_can_merge():
    here = os.path.dirname(os.path.abspath(__file__))
    for name in ("services/code_watch.py", "services/code_autofix.py", "routers/code_watch.py", "services/code_hosts.py"):
        with open(os.path.join(here, name), encoding="utf-8") as fh:
            source = fh.read()
        # Every host merges through a path that ends in /merge (GitHub, GitLab, Bitbucket, Gitea) or
        # by completing the request (Azure DevOps). Neither is anywhere in these modules; the only
        # "/merge" left is the phrase "pull/merge request" in two docstrings.
        endpoints = [m for m in re.findall(r"/merge\b[^\n]{0,12}", source) if not m.startswith("/merge request")]
        assert endpoints == [], (name, endpoints)
        for word in ("merge_method", "auto_merge", "enablePullRequestAutoMerge", "autoCompleteSetBy", "completionOptions",
                     "merge_when_pipeline_succeeds"):
            assert word not in source, (name, word)
    assert '"status": "completed"' not in source          # code_hosts.py, read last: how Azure DevOps completes a request
