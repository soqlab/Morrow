# Watching your code, and the changes Morrow opens by itself

Morrow can follow a GitHub repository on its own. There are two separate switches:

- **Watching.** Every pull request, and every push to the default branch, is read and checked for
  quantum-vulnerable cryptography. The result goes back to GitHub as one check on the commit and
  one comment on the pull request.
- **Changing.** Where Morrow already has a safe fix and its own checks have passed, it opens the
  pull request itself instead of waiting for someone to press the button.

Both are **off** until an administrator of your organization switches them on, for the organization
and for each repository. An installation that is upgraded and changes nothing sees no new behaviour.

**Morrow never merges.** Every pull request it opens waits for a person at your company.

> **Tested against a recorder only.** The test suite (`backend/test_code_watch.py`) replaces GitHub
> with a recorder that answers the way GitHub's documentation says it does. None of this has been run
> against a live GitHub account yet. See [What a live account still has to confirm](#what-a-live-account-still-has-to-confirm).

## What watching does

When a watched repository gets a pull request (`opened`, `reopened`, `synchronize`) or a push to
its default branch, GitHub tells Morrow through a webhook. Morrow answers the webhook at once, and
afterwards:

1. asks GitHub for the list of changed files and their changed lines, with **your organization's
   own stored credential**;
2. matches the added lines against the same patterns as the crypto gate (RSA, ECDSA, ECDH,
   classical JWT signing and so on, in Python, JavaScript/TypeScript, Go, Java/Kotlin, Rust, C and
   C++);
3. writes the result back:
   - **one check per commit**: a Check Run when the credential is a GitHub App, a commit status
     (`morrow/post-quantum`) when it is a personal access token, because GitHub only lets Apps
     create Check Runs;
   - **one comment per pull request**, edited in place on every push. A pull request that never had
     a finding gets no comment.

Each finding says what it is and what to replace it with, for example
"`src/keys.py:12` **critical**: PyCryptodome RSA key generation. Replace it: Use ML-KEM-768 (FIPS 203) ...".

The check is **advisory** by default: it reports and does not fail. Turn on "block on findings" for
a repository to make it fail while a critical or high finding is in the change.

Findings in source code are never fixed automatically. Morrow does not rewrite application code:
the author changes the call, and the next push is checked again. A line that is a false match is
skipped when it carries the comment `pq_gate_ignore`.

### What Morrow does with the content of a pull request

A pull request can come from anyone, including a fork. Its content is treated as text from a
stranger:

- it is **read and matched**, never executed. Morrow does not clone, check out or build the
  repository for watching; it reads the changed lines GitHub lists;
- it is **never sent to a language model**;
- nothing from it is written into a comment as Markdown. File names appear inside code spans; the
  changed lines themselves are not quoted at all;
- the matched line is not stored. A stored finding holds the file, the line number, the severity,
  what was found and what to replace it with.

## What changing does

Changing has four classes. An administrator names the ones Morrow may act on; none is on by default.

| Class | What Morrow does by itself |
|---|---|
| `config` | A fix to a configuration file (`.tf`, `.hcl`, `.yaml`, `.yml`, `.json`, `.conf`, `.properties`) that **a person approved** and that **passed validation** opens its pull request without the button. |
| `drift` | When a merged fix is undone in the repository, the follow-up that puts the validated content back opens its pull request. |
| `rollout` | Post-quantum rollouts an admin created in automatic mode are evaluated every five minutes: gates are checked, the next stage is proposed after the soak, the rollback is proposed when a gate fails. |
| `crypto_switch` | Crypto kill switch incidents an admin approved are refreshed every five minutes: merged requests are noticed, the rescan is requested, a switched asset is confirmed by that scan. |

Every automatic pull request:

- is on a branch that starts with `morrow-auto/`;
- says in its description that Morrow opened it by itself;
- is recorded in the audit log with the actor `morrow:automatic` (role `system`);
- is on the list of change requests (`GET /code-hosts/change-requests`) marked `automatic`.

All the checks the button has still apply: the `github_pr_creation` feature flag, the approval, the
passed validation, and the guardrail that refuses a change which adds or removes an IAM or firewall
line. On top of them:

- **one open request per finding.** A second remediation for the same file and finding does not get
  a second request while the first is open;
- **one attempt.** If opening the request fails, the reason is stored on the list of change requests
  and Morrow does not try again. The button is still there for a person. A request a person closes
  is not opened again;
- **an hourly ceiling** per organization (`MORROW_CODE_AUTO_MAX_REQUESTS_PER_HOUR`, default 10);
- the fix must have been validated against the repository's default branch.

When a check does not pass, nothing is opened and the reason is written, once, on the list of change
requests (state `skipped`).

## What Morrow will not do by itself

- Merge, approve or close a pull request.
- Change application code (`.py`, `.js`, `.ts`, `.java`, `.kt`, `.go`, `.rs`, `.c`, `.cpp` and the like).
- Ask a language model to write a fix. An automatic request contains only what a person approved
  and the validator accepted, or the validated content a drifted file had before.
- Approve a remediation. A person approves; only the step after validation is automatic.
- Push to your default branch, force-push, or delete a branch.
- Act on a repository that was not registered and switched on by an administrator.
- Retry in a loop.

## Switching it on

All of this is done by an **administrator** of the organization. Each step is in the audit log.

### In the console

The screen is called **Code watching**. Open it from **Integrations**, under Source control, or
from **Remediation**: each carries one line that says what the two switches are set to, with a
button. It is also in the command palette (Ctrl K, "Code watching") and at `/ui/#code-watch`.
Anyone in the organization can read it; only an administrator sees the forms and can move a switch.

It has five tabs, one job each:

1. **Sources.** Choose a stored credential (a code-host connection, or a GitHub token or GitHub App
   from the credential vault) and press **Add source**. The screen then shows the **Payload URL**
   and the **Secret**, each with a Copy button. The secret is on screen this once: store it, add
   the webhook in GitHub (content type `application/json`, events **Pull requests** and **Pushes**),
   then press **I have stored the secret**. **Rotate secret** on a source replaces the secret and
   shows the new one once; the old one stops working at that moment. **Remove** takes the source and the
   repositories registered under it away, and leaves the stored credential alone.
2. **Repositories.** Type `owner/name`, choose the source to read it through, and press **Register**.
   Morrow asks GitHub whether that credential really reaches the repository and says so on the
   screen when it does not. Each repository has three switches: **Watch**, **Change** and **Block**
   (the check fails on a critical or high finding). The row says what is in effect: a repository
   whose own switch is on while the organization's is off reads "Watching is on here and off for
   the organization: nothing is read."
3. **Switches.** The two organization switches, **Watching** and **Changing**, with a sentence under
   each that says what Morrow does now. Under Changing are the kinds of fix it may open by itself;
   a kind is saved when its box is ticked or cleared. The same tab lists what Morrow never does.
4. **Changes read.** Every pull request and push Morrow read, newest first: clean, how many
   findings, or not read with the reason. Open one for the file, the line, what was found and what
   to replace it with.
5. **Change requests.** Every pull request Morrow opened, by a person or by itself. The ones it
   opened by itself are marked, and the ones it did not open are listed with the reason. Morrow
   does not try those again.

A switch saves when it is moved. If the server refuses, the switch goes back and the screen says
why.

### Through the API

The same steps, for a script. They are the calls the console makes.

1. **Store a credential**, if you have not already: a code-host connection (`POST /code-hosts`,
   a GitHub personal access token) or a GitHub token or GitHub App in the credential vault.

2. **Name it as a source.**

   ```
   POST /code-watch/sources
   {"kind": "connection", "ref": "<connection id>"}      # or {"kind": "vault", "ref": "<credential number>"}
   ```

   The answer holds the source's **webhook address** and its **secret**. The secret is shown this
   once. `POST /code-watch/sources/{id}/rotate-secret` gives a new one.

3. **Add the webhook in GitHub** (repository or organization settings, or the GitHub App's settings):
   - Payload URL: the webhook address from step 2
   - Content type: `application/json`
   - Secret: the secret from step 2
   - Events: **Pull requests** and **Pushes**

4. **Register each repository.**

   ```
   POST /code-watch/repos
   {"source_id": "<source id>", "repository": "owner/name", "watching": true}
   ```

   Morrow asks GitHub, with that credential, whether the credential really reaches the repository.
   With a personal token it must be able to **write** to it: anyone's token can read a public
   repository, so reading alone does not make a repository yours to switch on.

5. **Switch watching on for the organization.**

   ```
   PUT /code-watch/settings
   {"watching": true}
   ```

6. **Changing, if you want it**, is a separate decision:

   ```
   PUT /code-watch/settings
   {"changing": true, "auto_classes": ["config", "drift"]}

   PATCH /code-watch/repos/{repo id}
   {"changing": true}
   ```

`GET /code-watch` shows the switches, sources, repositories, classes and limits. A repository is
watched (or changed) only when **both** its own switch and the organization's are on.

To stop: set `watching` or `changing` to `false`, for the organization or for one repository.
`DELETE /code-watch/sources/{id}` removes a source and its repositories; its webhook address stops
answering.

## What it needs

**A webhook that can reach Morrow.** The server must be reachable from GitHub at its public address
(`MORROW_PUBLIC_BASE_URL`). A self-hosted Morrow inside a company network needs a GitHub Enterprise
Server that can reach it.

**A credential with these permissions:**

| | Watching | Changing |
|---|---|---|
| GitHub App | Metadata: read · Contents: read · Pull requests: read and write · Checks: read and write | also Contents: read and write |
| Fine-grained personal token | Metadata: read · Contents: read · Pull requests: read and write · Commit statuses: read and write | also Contents: read and write |
| Classic personal token | `repo` | `repo` |

Morrow uses only the credential your organization stored. A token is never taken from a webhook or
from a request.

**A worker, for a busy installation.** With a Celery worker and broker the scan runs on the worker.
Without them it runs in the server right after the webhook is answered. The scheduled pass for the
`rollout` and `crypto_switch` classes runs every five minutes on the worker with the scheduler
(`celery beat`); without them, run `python -m services.code_autofix --tick` from `backend/` on a
timer of your own.

## Two webhook addresses

| Address | Secret | Who uses it |
|---|---|---|
| `POST /integrations/github/webhook/{source id}` | that source's own | Every organization on a hosted Morrow, and anyone using a personal token. This is the one the steps above set up. |
| `POST /integrations/github/webhook` | `GITHUB_WEBHOOK_SECRET`, one for the whole server | A self-hosted Morrow with one GitHub App whose webhook already points here. |

The server-wide address has one secret, so a valid signature says the delivery is GitHub's and
nothing about whose it is. Morrow acts on such a delivery only when it carries a GitHub App
installation id and **exactly one** organization registered that repository through that
installation. Anything else is answered and ignored.

A delivery to a source's address is checked against that source's secret only. An address nobody
registered answers the same way as a wrong signature (401). A delivery about a repository the
organization did not register is answered and ignored.

## Limits

| Setting | Default | What it bounds |
|---|---|---|
| `MORROW_CODE_WATCH_MAX_RUNS_PER_HOUR` | 120 | Changes read for one organization in an hour. Past it, deliveries are ignored and one line says so. |
| `MORROW_CODE_WATCH_MAX_FILES` | 300 | Source files read from one pull request or push. |
| `MORROW_CODE_WATCH_MAX_DIFF_BYTES` | 1000000 | Changed text read from one pull request or push. |
| `MORROW_CODE_AUTO_MAX_REQUESTS_PER_HOUR` | 10 | Pull requests Morrow opens by itself for one organization in an hour. |

A change larger than the limits is read up to them, and the check says only part of it was read.
A delivery that arrives twice does nothing twice (by delivery id, and by commit). A change that
could not be read is stored as failed with the reason and is not tried again; the next push is.

## Reading the results

In the console: the **Changes read** and **Change requests** tabs of Code watching.

| Route | Who | What |
|---|---|---|
| `GET /code-watch` | any role | switches, sources, repositories, classes, limits |
| `GET /code-watch/runs` | any role | what Morrow read, newest first (`?repository=owner/name`) |
| `GET /code-watch/runs/{id}` | any role | one result with its findings |
| `GET /code-hosts/change-requests` | any role | every pull or merge request Morrow opened, by a person or by itself, and the automatic ones it did not open with the reason (`?automatic=true`, `?state=open|merged|closed|failed|skipped`, `?source=remediation|pq_rollout|crypto_switch|autopilot|manual`) |

## Not built yet

- **GitLab, Bitbucket, Azure DevOps and Gitea/Forgejo.** Morrow can open requests on them when a
  person asks. It does not receive their webhooks, so watching and the automatic `config` and `drift`
  requests are GitHub only.
- GitHub Enterprise Server works through a code-host connection (a personal token and the server's
  address). A GitHub App in the credential vault is read against github.com only.
- Validation and drift checks, which the `config` and `drift` classes follow, are GitHub only.

## What a live account still has to confirm

- That a fine-grained personal token's repository answer carries the `permissions` block Morrow
  reads to decide the token can write.
- The exact permission names in the table above, against a new GitHub App and a new fine-grained token.
- That GitHub accepts the Check Run annotations for a pull request from a fork.
