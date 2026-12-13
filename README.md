# Email Analyzer

Classifies an email as **phishing**, **spam**, or **legitimate** and shows why, with
evidence for **links**, **sender**, and **language**. Built for small-business
administrators and security reviewers.

Status: **Milestone 2 (Week 2) plus Outlook sign-in**. Parsers, extractors, API, and a TF-IDF + logistic regression
baseline with a fixed-seed training and evaluation workflow. Without a trained model file the
API falls back to the rule-based placeholder.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
make install
make test
make run        # http://127.0.0.1:8000/docs
```

Try it:

```bash
curl -s localhost:8000/analyze -H 'content-type: application/json' \
  -d "$(python -c 'import json;print(json.dumps({"raw_email":open("data/samples/phish_credential.eml").read()}))')"
```

## Layout

```
app/
  config.py        settings (ATTACHMENTS_ENABLED=false by default, size limits)
  parsing/         EML and CSV import into one Message format
  features/        link / sender / language extractors (pure functions, no network)
  models/          placeholder classifier (swap for the trained baseline in Week 2)
  pipeline.py      analyze_message(): parse -> signals -> verdict -> plain summary
  api/main.py      FastAPI: /health, /model/version, /analyze
scripts/build_dataset.py   merge public datasets (see data/README.md)
data/samples/      synthetic emails used by tests (no real data)
tests/             pytest suite
```

## Safety defaults

- Email HTML is converted to inert text; nothing is executed.
- Links are never fetched. API output shows them defanged (`hxxp://example[.]com`).
- Attachments: metadata only (name, type, size, SHA-256). Contents are never opened.
- Analysis makes no network calls (covered by a test).
- Real email data is git-ignored. Tests use synthetic samples only.

## Week 1 checklist

- [x] Repo layout, CI (ruff + pytest on every PR)
- [x] EML and CSV parsers with limits and row-level errors
- [x] Link, sender, and language extractors with tests
- [x] Minimal `/analyze` endpoint
- [ ] Protect `main` on GitHub: require a pull request review and passing CI
- [ ] Add pre-commit with secret scanning
- [ ] Download datasets and run `make build-data` (data/README.md)

## Next (Week 2)

Baseline model (TF-IDF + logistic regression), fixed-seed evaluation script, CSV and
`.eml` upload endpoints, reputation provider interface (local default, API optional).

## Train and evaluate the baseline

```bash
python scripts/build_dataset.py --raw data/raw --out data/processed/merged.csv
python scripts/build_dataset.py --phishing-pot data/raw/phishing_pot
python scripts/train_baseline.py --data data/processed/merged.csv
python scripts/evaluate.py --data data/processed/test_phishing_pot.csv
```

- Training uses a fixed seed and a stratified 80/20 split. The same data and seed give identical metrics (tested).
- Outputs go to `artifacts/` (git-ignored): `baseline.joblib`, `metrics_validation.json`.
- The API loads `artifacts/baseline.joblib` automatically. Set `MODEL_PATH` to use another file,
  or `MODEL_PATH=disabled` to force the placeholder rules.
- The model decides the label. Rule signals stay as evidence. Low confidence, or strong rule signals
  that disagree with the model, mark the email **uncertain** for human review.
- Model files are pickles. Only load files you trained yourself.
- Phishing Pot is phishing only, so it measures recall. Judge false positives on legitimate mail.

## Sign in with Outlook (work or personal Microsoft accounts)

Users sign in with Microsoft and the app reads their inbox through Microsoft Graph, read-only.
Nothing is written to the mailbox: no moving, deleting, flagging or sending. Mail is fetched and
analyzed on demand and is not stored.

### 1. Register the app
Microsoft Entra admin center: https://entra.microsoft.com
Go to Identity > Applications > App registrations > New registration.
Official guide: https://learn.microsoft.com/entra/identity-platform/quickstart-register-app

- Supported account types: **Accounts in any organizational directory and personal Microsoft accounts**
- Redirect URI: platform **Web**, `http://localhost:8000/auth/callback`
- After creating it, copy the **Application (client) ID**.
- Certificates & secrets > New client secret. **Copy the secret value now**, it is shown only once.
- API permissions > Add a permission > Microsoft Graph > Delegated: `User.Read`, `Mail.Read`.
  (`offline_access` is added automatically by the sign-in library.) Add no write or send permissions.

### 2. Configure
Copy `.env.example` to `.env` (git-ignored) and fill in `MS_CLIENT_ID` and `MS_CLIENT_SECRET`.
Never commit the secret.

### 3. Run and sign in
```bash
uvicorn app.api.main:app --env-file .env
```
Open http://localhost:8000/auth/login in the browser. Use `localhost`, not `127.0.0.1`: the sign-in
cookie is tied to the host name and must match the redirect URI.

| Endpoint | Purpose |
|---|---|
| `GET /auth/login` | Start Microsoft sign-in |
| `GET /auth/callback` | Microsoft redirects here (do not call directly) |
| `GET /auth/me` | Who is signed in |
| `POST /auth/logout` | End the session and delete its tokens |
| `GET /mail/messages?limit=25` | Newest inbox messages, each with a verdict |
| `GET /mail/messages/{id}` | Full evidence for one message |

### Security notes
- Tokens stay on the server. The browser holds only a random session id (HttpOnly, SameSite=Lax cookie).
- The session id is replaced after sign-in. Set `SESSION_COOKIE_SECURE=true` behind HTTPS.
- The Graph token is sent only to the configured Graph host, including when following paging links.
- Links in previews and results are defanged. Message bodies are not returned or logged.
- Sessions are in memory: they are lost on restart and work with one process only. Replace the store
  with an encrypted database or Redis before running several workers.
- Logging out deletes the server-side session. To revoke the app's permission entirely, remove it in
  the Microsoft account's app permissions page.
- If a work account shows an "admin approval required" screen, the tenant admin must approve the app.
  For company rollouts, plan publisher verification for the app registration.
- Tests use synthetic Graph responses only. CI never touches a real mailbox.

## Review queue and corrections

Users can share a suspicious (or wrongly flagged) email with security reviewers. Nothing is shared
automatically, so a reviewer never sees mail the user did not choose to report.

1. **Report:** `POST /mail/messages/{id}/report` (any signed-in user, optional note). The server
   re-reads the email from Outlook with the user's own token and stores a **redacted** record:
   masked sender address, link hosts and flags (no URLs), the evidence panels, the verdict, and a
   redacted snippet. No raw body, no full addresses, no link query strings.
2. **Review:** reviewers (usernames in `REVIEWER_USERNAMES`) use `GET /review/queue`, then
   `POST /review/{id}/claim`, then `POST /review/{id}/resolve` with `confirm` or `correct`
   (plus `final_label` and a note), then `POST /review/{id}/close`.
   Changing a phishing or spam verdict to legitimate requires a note.
3. **Metrics:** `GET /review/stats` counts false positives, false negatives, and phishing/spam
   mix-ups among reviewed reports. These are shares of reviewed items, not population rates.
4. **Exports (reviewers):** `GET /export/incidents.csv` (filter by `status`, `label`, `since`,
   `until`) and `GET /export/feedback.csv`. Cells starting with `=`, `+`, `-` or `@` are neutralized.
5. **Audit log:** every action is recorded. The database rejects updates and deletes on it.

Easiest way to try it: open http://localhost:8000/docs, sign in at `/auth/login` first, put your
own Microsoft username in `REVIEWER_USERNAMES`, and restart the server.

### Retraining with corrections
Retraining is a deliberate step, never automatic:

```bash
curl -b cookies.txt http://localhost:8000/export/feedback.csv -o data/feedback.csv   # or download in the browser
python scripts/train_baseline.py --data data/processed/merged.csv --feedback data/feedback.csv
python scripts/evaluate.py --data data/processed/test_phishing_pot.csv
```

Corrected examples are added to the training split only, each counted `--feedback-weight` (default 5)
times, so a handful of corrections can outweigh a bias learned from thousands of old emails.
Re-check the corrected emails and the Phishing Pot recall after every retrain.

### Privacy decisions to confirm
- `FEEDBACK_TEXT_CHARS` (default 2000) keeps a redacted copy of each reported email's text so it can
  be used for retraining. Set it to 0 to keep none (corrections then count in metrics only).
  Get approval for this retention before using real company mail.
- Set `REPORT_HASH_SECRET` to a private value. It protects the hashed reporter and message references.
- `ReviewStore.purge_older_than(days)` implements retention. Schedule it for your deployment.

## Measuring the whole product

`scripts/evaluate_pipeline.py` runs the real pipeline (model + rules + review thresholds) on raw
emails. Measure BOTH sides before changing any threshold:

```bash
# recall side: recent phishing (every email here is phishing)
python scripts/evaluate_pipeline.py --eml-dir data/raw/phishing_pot

# false-alarm side: legitimate mail (SpamAssassin ham files have no extension)
python scripts/evaluate_pipeline.py --eml-dir data/raw/spamassassin/easy_ham --all-files --expect legitimate
```

Escalation thresholds (environment variables, defaults in `app/models/classifier.py`):
`REVIEW_RULE_SCORE` (3), `REVIEW_SPAM_P_PHISHING` (0.10), `REVIEW_LEGIT_P_PHISHING` (0.05).
Lowering them catches more phishing and sends more legitimate mail to review.

## Does the model work on mail from a source it has never seen?

A random split of one merged file hides source bias (phishing from one corpus, legitimate mail from
another), so validation scores look much better than real performance. Test it directly:

```bash
python scripts/train_baseline.py --data data/processed/merged.csv --holdout-source enron --out artifacts/holdout_enron.joblib --metrics-out artifacts/holdout_enron.json
python scripts/train_baseline.py --data data/processed/merged.csv --holdout-source spamassassin --out artifacts/holdout_sa.joblib --metrics-out artifacts/holdout_sa.json
```

Each run trains on every source except the named one and validates on that source alone. Compare the
false positive rate on legitimate mail with the random-split number. A large gap means the model is
learning the source, not the content.

## Calibrating the model for a deployment's own mail

A model trained on other sources can rank a new source's emails sensibly while its yes/no decisions are
badly off (most legitimate mail called spam). A few labeled emails from the deployment fix much of that.

```bash
# 1. see how many labeled examples help on a held-out source
python scripts/calibration_experiment.py --model artifacts/holdout_sa.joblib --source spamassassin

# 2. fit a calibration file from labeled emails, then point the app at it
python scripts/calibrate_model.py --model artifacts/baseline.joblib --data my_labeled.csv --out artifacts/calibration.joblib
set CALIBRATION_PATH=artifacts\calibration.joblib
```

- Default method `bias` fits one number per class, only for classes present in the sample, so a class
  that is absent (for example phishing) is not suppressed. `--method full` fits a 3x3 layer and drops
  classes missing from the sample, so avoid it unless the sample holds every class.
- The labeled sample must be a random sample of the mail you will really see, including ordinary
  legitimate mail, with realistic proportions. A sample of only suspicious emails teaches the wrong correction.
- The model version shows a `+cal` suffix when a calibration is applied.
- Calibration repairs score offsets. It cannot restore signal the model never learned.

## Choosing review thresholds

Every threshold trades missed phishing against legitimate mail sent to review. Measure both sides, then sweep:

```bash
python scripts/evaluate_pipeline.py --eml-dir data/raw/phishing_pot --model M --calibration C --save-scores artifacts/scores_phishing.json
python scripts/evaluate_pipeline.py --eml-dir data/raw/spamassassin/easy_ham --all-files --expect legitimate --model M --calibration C --save-scores artifacts/scores_ham.json
python scripts/threshold_sweep.py --phishing artifacts/scores_phishing.json --legitimate artifacts/scores_ham.json
```

The saved scores are numbers only (no email content). Settings chosen on the same data you measured are
optimistic, so confirm the chosen row on emails the sweep never saw. The app reads the chosen values from
`REVIEW_RULE_SCORE`, `REVIEW_SPAM_P_PHISHING` and `REVIEW_LEGIT_P_PHISHING`.

## Web interface

Start the server and open **http://localhost:8000/** (use `localhost`, not `127.0.0.1`).

- **Inbox:** your newest messages with a verdict badge, a reading pane with the sender, link and language
  evidence, and a **Report to security** button. A doubtful result always reads "Needs review", never the raw label.
- **Review** (visible only to usernames listed in `REVIEWER_USERNAMES`): counts, the queue, claim and resolve
  forms, and the CSV exports.
- Plain HTML, CSS and JavaScript in `app/static`, with no build step. Anything that comes from an email is
  inserted as text, never as HTML, and the page runs under a strict Content-Security-Policy
  (`tests/test_static_files.py` and `tests/test_ui_routes.py` guard both).

## Calibrate (each user labels a sample of their own mail)

Open **Calibrate** in the web interface. The app shows a random sample of your recent inbox, one email at a
time. Mark each as **Normal**, **Spam** or **Phishing** (or skip). After at least 20 labels covering two
different kinds, click **Apply my calibration**. Verdicts in your inbox then use the correction
(the model version shows a `+user` suffix).

- **Privacy:** only the model's three scores, your label and a keyed hash of the message id are stored
  (table `calibration_labels`). Never the subject, text or addresses. **Remove my labels and calibration**
  deletes everything for your account.
- **Per user:** one person's calibration never affects another's.
- **Model changes:** a calibration is tied to the model it was fitted for. After retraining, labels made with
  the old model stop applying and you label again.
- **Honest limits:** the accuracy shown after applying is measured on the same emails you labeled, so it is
  optimistic. Label a random mix of your mail, not only the suspicious messages.
- Endpoints: `GET /calibration/status`, `GET /calibration/sample`, `POST /calibration/label`,
  `POST /calibration/fit`, `DELETE /calibration/reset`.
- Set `REPORT_HASH_SECRET` in `.env`. It keys the hashes.

## Junk folder, self-review rule, retention

- **Junk folder:** the inbox screen has a **Folder** choice (Inbox or Junk). Outlook's own filter sometimes puts
  suspicious or legitimate mail in Junk, so the app can read it too (`GET /mail/messages?folder=junk`). Only the
  Inbox and Junk folders can be read.
- **Separation of duties:** set `ALLOW_SELF_REVIEW=false` in `.env` and nobody can claim, resolve or close a report
  they filed themselves (HTTP 403). It defaults to `true` so one person can test alone. Use `false` in production.
- **Retention:** `python scripts/purge_old_data.py` deletes reports and calibration labels older than
  `RETENTION_DAYS` (default 90) and records only the counts in the audit log. Schedule it nightly with Windows
  Task Scheduler, running the command in the project folder.

## Reading the message

Selecting an email in the inbox shows its text above the evidence (`GET /mail/messages/{id}` returns `body`
and `body_truncated`). The list view still returns only a short preview.

- Shown as **plain text**: HTML is reduced to text with scripts and styles dropped, so nothing in an email can run.
- Links are **defanged** (`hxxp://example[.]com`) so they cannot be clicked by accident.
- Control characters and text-direction overrides are removed, so a filename like `invoice<RTL>gpj.exe` cannot
  be disguised.
- Capped at 20,000 characters (the page says when text was cut). The text is read from Outlook when you open the
  email and is not stored.

## Model versions and calibration

Every training run gets its own version, for example `baseline-0.1.0-3fa9c1d2`. The last part is derived from the
training data (including corrections) and settings, so:

- retraining on **different** data or settings gives a new version, and every user's calibration is marked
  **Out of date** (the Calibrate page says so and shows both versions). Users label again;
- repeating the **same** training (same data, same seed) gives the same version, and calibrations stay valid.

After training, **restart the server**. It keeps the loaded model in memory.

## Seeing what a calibration changed

After **Apply my calibration**, the Calibrate page scores your 25 newest emails without and with the correction
and shows the counts per verdict (before and after) and which emails changed (`GET /calibration/preview`).
Nothing is stored. It shows how verdicts *moved*, not whether they are right, so spot-check a few of the
changed emails yourself.
