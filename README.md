# HoneyWatch

### Honeypot Attack Monitoring & Security Intelligence

HoneyWatch is a controlled cybersecurity monitoring platform built
around the [Cowrie](https://github.com/cowrie/cowrie) SSH/Telnet
honeypot. It ingests Cowrie's JSON telemetry in real time, stores it in
MySQL, analyses attacker behaviour, and presents the results through a
Flask dashboard and a PDF executive report.

> **Python establishes the facts. The LLM explains the facts.**

**Status:** portfolio-grade lab project, verified in a VirtualBox lab
(see [What is verified](#what-is-verified)). It is not hardened for
internet-facing or multi-user production use; see
[Known limitations](#known-limitations) and the
[threat model](docs/THREAT_MODEL.md).

------------------------------------------------------------------------

## Architecture

``` text
Controlled attacker (Kali VM, host-only network)
        │  SSH :2222
        ▼
Cowrie honeypot  ──►  cowrie.json (JSON lines, attacker-controlled content)
                              │
              ┌───────────────┴────────────────┐
              ▼                                ▼
   log_watcher.py  (real-time)        parse_logs.py  (separate, one-off
   polls every 2 s, resumes from       batch import of historical logs)
   saved offsets after restarts               │
              └───────────────┬────────────────┘
                              ▼
                    MySQL  (cowrie_logs)
                              │
              ┌───────────────┴────────────────────────────┐
              ▼                                            ▼
   Security intelligence                          Flask API (127.0.0.1 only)
   • evidence_analyzer.py                                  │
   • bot_human_classifier.py                     ┌─────────┴──────────┐
   • ai_summarizer.py  (optional local LLM)      ▼                    ▼
   • ai_mitigation.py  (advice only)          Dashboard        PDF report / CSV
```

The real-time path is `log_watcher.py`, which the dashboard starts in a
background thread. `parse_logs.py` is a separate batch importer and is
not part of the live pipeline.

------------------------------------------------------------------------

## What is verified

| Capability | Evidence |
|---|---|
| Real-time ingestion (offsets, partial lines, malformed JSON, rotation, retries) | `test_log_watcher.py` |
| Restarts do not re-ingest the log | `test_log_watcher_state.py`; verified on the VM against a test database and against live data |
| MySQL schema contract and isolated integration flow | `test_mysql_schema.py`; `test_mysql_integration.py` (14/14 on the VM, opt-in) |
| Evidence extraction and grounded AI summaries | `test_evidence_analyzer.py`, `test_ai_summarizer.py` |
| Advisory-only mitigations | `test_ai_mitigation.py` |
| PDF report (escaping, real UTC timestamps, scope disclosure) | `test_report_generator.py`, plus a sample PDF inspected page by page |
| Dashboard hardening (XSS, CSV formula injection, Host checks, error handling) | `test_dashboard_xss.js`, `test_dashboard_security.py` |
| Bot/human classifier scoring rules | `test_bot_human_classifier.py` (synthetic cases) |

Totals at the time of writing: **119 Python unit tests** (1 opt-in MySQL
test skipped by default), **4 Node.js XSS tests**, and **14 MySQL
integration tests** run on the Ubuntu VM.

What has **not** been established: the classifier's accuracy on labelled
real-world traffic, and behaviour under internet exposure or heavy load.

------------------------------------------------------------------------

## Quick start: demo mode (no MySQL, no honeypot)

This runs the dashboard on any machine with Python 3.12+ using seeded
demo data in a local SQLite file. The demo data is synthetic lab
traffic.

**Linux / macOS**

``` bash
git clone https://github.com/Kiki-byte-io/HoneyWatch.git
cd HoneyWatch
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

export COWRIE_DB_TYPE=sqlite COWRIE_SQLITE_PATH="$PWD/demo.db" HONEYWATCH_ENABLE_LOG_WATCHER=0
python seed_vm_logs.py          # creates demo.db and fills it with demo data
python dashboard/app.py         # then open http://127.0.0.1:5000
```

**Windows (PowerShell)**

``` powershell
git clone https://github.com/Kiki-byte-io/HoneyWatch.git
cd HoneyWatch
python -m venv .venv; .venv\Scripts\Activate.ps1
pip install -r requirements.txt

$env:COWRIE_DB_TYPE="sqlite"; $env:COWRIE_SQLITE_PATH="$PWD\demo.db"; $env:HONEYWATCH_ENABLE_LOG_WATCHER="0"
python seed_vm_logs.py
python dashboard/app.py
```

Notes:

- If PowerShell refuses to run `Activate.ps1`, allow local scripts for
  this window only with
  `Set-ExecutionPolicy -Scope Process RemoteSigned`.
- `seed_vm_logs.py` **replaces** all rows in the SQLite file it is
  pointed at. It never touches MySQL.
- The watcher is disabled in demo mode because its upsert SQL is
  MySQL-only.
- `*.db` files are git-ignored.

------------------------------------------------------------------------

## Full lab setup (Ubuntu VM)

The reference lab uses two VirtualBox VMs on a host-only network: Kali
as the controlled attacker and Ubuntu running Cowrie, MySQL and
HoneyWatch. The honeypot VM also has a NAT adapter for package
installation.

### 1. Cowrie

``` bash
sudo apt update
sudo apt install -y git python3-venv python3-pip
git clone https://github.com/cowrie/cowrie.git
cd cowrie
python3 -m venv cowrie-env && source cowrie-env/bin/activate
pip install -e .
cp src/cowrie/data/etc/cowrie.cfg.dist src/cowrie/data/etc/cowrie.cfg
cowrie start && cowrie status
sudo ss -tlnp | grep 2222
```

Cowrie writes JSON events (`cowrie.session.connect`,
`cowrie.login.success`, `cowrie.login.failed`, `cowrie.command.input`,
`cowrie.session.closed`) to `var/log/cowrie/cowrie.json`. Point
HoneyWatch at that file with `COWRIE_LOG_GLOB` (see
[Configuration](#configuration)).

### 2. MySQL database and a least-privilege account

``` bash
sudo apt install -y mysql-server
sudo mysql -e "CREATE DATABASE cowrie_logs CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
sudo mysql cowrie_logs < schema/mysql.sql
sudo mysql        # opens a MySQL prompt as the administrator
```

At the `mysql>` prompt, create the application account with a password
of your choice, typed there rather than in a shell command:

``` sql
CREATE USER 'cowrie_app'@'localhost' IDENTIFIED BY '<choose-a-password>';
GRANT SELECT, INSERT, UPDATE ON cowrie_logs.sessions       TO 'cowrie_app'@'localhost';
GRANT SELECT, INSERT         ON cowrie_logs.login_attempts TO 'cowrie_app'@'localhost';
GRANT SELECT, INSERT         ON cowrie_logs.commands       TO 'cowrie_app'@'localhost';
```

These grants match exactly what the application runs. It never deletes,
alters or drops anything.

### 3. HoneyWatch

``` bash
git clone https://github.com/Kiki-byte-io/HoneyWatch.git ~/HoneyWatch
cd ~/HoneyWatch
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Create a private settings loader outside the repository. It asks for
the password each time with hidden input, so the password is never
stored on disk or in shell history:

``` bash
mkdir -p ~/.config/honeywatch && cat > ~/.config/honeywatch/live.env <<'EOF'
export COWRIE_DB_TYPE=mysql COWRIE_DB_HOST=localhost COWRIE_DB_NAME=cowrie_logs COWRIE_DB_USER=cowrie_app
export COWRIE_LOG_GLOB="$HOME/cowrie/var/log/cowrie/cowrie.json*"
read -s -p "cowrie_app password: " COWRIE_DB_PASSWORD; echo; export COWRIE_DB_PASSWORD
EOF
chmod 600 ~/.config/honeywatch/live.env
```

Adjust `COWRIE_LOG_GLOB` if Cowrie's log lives elsewhere.

### 4. Run

``` bash
cd ~/HoneyWatch && source .venv/bin/activate && source ~/.config/honeywatch/live.env
python dashboard/app.py
```

Open `http://127.0.0.1:5000` in a browser **inside the VM**. The server
binds to localhost only, because the dashboard has no authentication.
Leave the terminal open while you use it; Ctrl+C stops it.

Running `dashboard/app.py` directly also starts the log watcher. It
saves its read position to `~/.honeywatch/watcher_state.json`, so
restarts continue where they left off. Importing the app under a WSGI
server does not start the watcher.

### 5. Optional: local LLM summaries

The AI summary uses a local [Ollama](https://ollama.com) model
(`llama3.2:3b` on `localhost:11434`) when one is available:

``` bash
ollama pull llama3.2:3b
```

Without Ollama, HoneyWatch falls back to a deterministic summary built
only from stored evidence. Model output is length-checked before it is
displayed, and the prompt tells the model to treat attacker-typed log
content as data, not instructions.

### 6. Generate telemetry (from Kali)

``` bash
ssh -p 2222 root@<HONEYPOT_HOST_ONLY_IP>
whoami; id; uname -a; ls -la; cat /etc/passwd; exit
```

Only test systems you own or are explicitly authorised to test.

------------------------------------------------------------------------

## Running the tests

### Unit tests (no database needed)

``` bash
HONEYWATCH_ENABLE_LOG_WATCHER=0 python -m unittest discover
```

Expected: `Ran 119 tests ... OK (skipped=1)`. The skipped test is the
opt-in MySQL integration test. Some log lines (for example "Access
denied" or "database unavailable") are deliberate failures simulated by
the tests, not errors.

### Dashboard XSS tests (Node.js 18+)

``` bash
node test_dashboard_xss.js
```

### MySQL integration tests (opt-in, disposable database only)

These tests create the schema and insert and delete their own rows, so
they need a **separate disposable database and account**. They refuse
to run against `cowrie_logs`, and they require a database name starting
with `honeywatch_test_`.

One-time setup, at the `sudo mysql` prompt:

``` sql
CREATE DATABASE honeywatch_test_integration CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'honeywatch_test'@'localhost' IDENTIFIED BY '<choose-a-test-password>';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, REFERENCES
  ON honeywatch_test_integration.* TO 'honeywatch_test'@'localhost';
```

Run them:

``` bash
export COWRIE_DB_TYPE=mysql COWRIE_DB_HOST=localhost \
       COWRIE_DB_NAME=honeywatch_test_integration COWRIE_DB_USER=honeywatch_test
read -s -p "honeywatch_test password: " COWRIE_DB_PASSWORD; echo; export COWRIE_DB_PASSWORD
HONEYWATCH_ENABLE_LOG_WATCHER=0 HONEYWATCH_MYSQL_INTEGRATION=1 python -m unittest test_mysql_integration -v
```

Expected: 14 tests, all `ok`. Close the terminal afterwards to clear the
test settings.

------------------------------------------------------------------------

## Controlled end-to-end check

This proves the real-time path (log file → watcher → MySQL) and the
restart guarantee using a three-event fixture and the **test** database.
Load the test settings from the previous section first. The guard line
refuses to run unless the test database is selected.

``` bash
[ "$COWRIE_DB_NAME" = honeywatch_test_integration ] && {
  rm -rf /tmp/hw-check && mkdir -p /tmp/hw-check
  printf '%s\n' \
    '{"eventid":"cowrie.session.connect","session":"hwe2echeck1","src_ip":"203.0.113.9","src_port":4000,"dst_port":2222,"timestamp":"2026-11-14T01:00:00.000000Z"}' \
    '{"eventid":"cowrie.login.failed","session":"hwe2echeck1","username":"root","password":"x","timestamp":"2026-11-14T01:00:01.000000Z"}' \
    '{"eventid":"cowrie.command.input","session":"hwe2echeck1","input":"whoami","timestamp":"2026-11-14T01:00:02.000000Z"}' \
    > /tmp/hw-check/cowrie.json
  export COWRIE_LOG_GLOB=/tmp/hw-check/cowrie.json HONEYWATCH_WATCHER_STATE=/tmp/hw-check/state.json
  python log_watcher.py      # expect: 3 new log events processed
  python log_watcher.py      # expect: 0 (restart resumes from the saved offset)
} || echo "STOPPED: test database settings are not loaded"
```

To see the events in the UI, run `python dashboard/app.py` in the same
terminal and open the Sessions page.

Afterwards, remove the fixture rows by their session ID. MySQL prompts
for the test password:

``` bash
mysql -u honeywatch_test -p honeywatch_test_integration -e "
DELETE FROM commands WHERE session_id='hwe2echeck1';
DELETE FROM login_attempts WHERE session_id='hwe2echeck1';
DELETE FROM sessions WHERE session_id='hwe2echeck1';"
rm -rf /tmp/hw-check
```

------------------------------------------------------------------------

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `COWRIE_DB_TYPE` | `mysql` | `mysql`, or `sqlite` for the local demo. `auto` falls back to SQLite with a logged warning. |
| `COWRIE_DB_HOST` | `localhost` | MySQL host |
| `COWRIE_DB_NAME` | `cowrie_logs` | Database name |
| `COWRIE_DB_USER` | `cowrie_app` | Database account |
| `COWRIE_DB_PASSWORD` | *(empty)* | Supply at runtime; never commit it |
| `COWRIE_SQLITE_PATH` | `cowrie_logs.db` in the repo | SQLite file for demo mode |
| `COWRIE_LOG_GLOB` | `~/cowrie-honeypot-capture/cowrie/var/log/cowrie/cowrie.json*` | Cowrie JSON log files to watch |
| `HONEYWATCH_ENABLE_LOG_WATCHER` | `1` | `0` disables the watcher when running `dashboard/app.py` |
| `HONEYWATCH_WATCHER_STATE` | `~/.honeywatch/watcher_state.json` | Where the watcher saves read offsets |
| `HONEYWATCH_TRUSTED_HOSTS` | `127.0.0.1,localhost` | Host headers the dashboard accepts |
| `HONEYWATCH_MYSQL_INTEGRATION` | *(unset)* | `1` opts in to the MySQL integration tests |

------------------------------------------------------------------------

## Security intelligence layer

### Evidence analyzer

Deterministic extraction from stored telemetry: successful and failed
logins, executed commands, reconnaissance commands, and a meaning for
each known command. Unknown commands are labelled as unrecognised rather
than given a guessed meaning, and missing fields are reported as
unknown, never filled in.

### Bot vs human classifier

An explainable heuristic that produces a 0–100 automation score:

| Indicator | Max points |
|---|---:|
| Command timing (share of gaps under 3 seconds) | 40 |
| Repeated command sequences across sessions | 40 |
| High session frequency from one source | 20 |
| Repeated source IP | context only, not scored |

It only reaches a conclusion with at least 3 sessions, 10 commands and 2
non-zero indicators. The possible results are *Likely Automated*
(≥ 60), *Possibly Automated* (≥ 30) and *Insufficient Evidence*. It is a
behavioural indicator, not proof, and it has not been evaluated against
labelled real-world traffic.

### AI attack summary

A deterministic summary is always produced from verified evidence. If a
local Llama 3.2 3B model is available through Ollama, it rewrites that
evidence as prose, under constraints. The assessment logic only states
what the telemetry supports; for example, a session with no logins or
commands is never described as an attack.

### Mitigation recommendations

Rule-based, evidence-linked recommendations, each with its reason. They
are advice for a human to review; HoneyWatch never blocks or changes
anything on its own.

An observed command is evidence that the command was entered into the
honeypot. It is not proof of successful execution, compromise, or
real-world impact.

------------------------------------------------------------------------

## Dashboard

Views: Overview, Attack Monitor, Sessions (with per-session flow), IP
Analysis, Command Analysis, Credentials (passwords always redacted),
Timeline, Log Viewer, Executive Report (PDF), and Settings &
Architecture.

### Dashboard screenshots

#### Overview Dashboard

<img width="1785" height="848" alt="HoneyWatch overview dashboard" src="https://github.com/user-attachments/assets/6d1c42c7-ae40-4f6d-b8b5-ccc8803b20c9" />

#### Attack Monitor

<img width="1600" height="900" alt="HoneyWatch attack monitor" src="https://github.com/user-attachments/assets/3f7605a0-fb36-4cac-a495-f8052a810dfb" />

#### Command Analysis

<img width="1600" height="900" alt="HoneyWatch command analysis" src="https://github.com/user-attachments/assets/c5b90784-1843-4c3b-b601-e3597c6d0794" />

------------------------------------------------------------------------

## Security

The full threat model, audit findings, fixes and remaining risks are in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). In short:

- Attacker-controlled values are treated as data at every boundary:
  parameterised SQL, text-only DOM rendering, escaped PDF markup,
  formula-safe CSV export, and an LLM prompt marked as untrusted.
- The dashboard binds to `127.0.0.1`, validates Host headers against
  DNS rebinding, sets baseline security headers, and returns generic
  error messages.
- Credentials come only from the environment. The application database
  account has only the privileges the code uses.
- Captured passwords are stored for research but never shown in the UI,
  reports or exports.

Never commit passwords, API keys, `.env` files, database dumps or raw
honeypot logs.

------------------------------------------------------------------------

## Known limitations

- **No authentication.** Safe only while bound to localhost on a
  single-user lab machine. Do not expose port 5000.
- **Heuristic classifier.** It has not been validated against labelled
  real-world traffic.
- **LLM output** can still be wrong. The deterministic summary is the
  reference.
- **Schema drift.** The original lab database stores timestamps as
  `DATETIME(6)`, while `schema/mysql.sql` defines `VARCHAR(64)`. Both
  work with the current code; they will be reconciled.
- **Scale.** Several endpoints load whole tables per request, which is
  fine for lab volumes but not for large datasets.
- **Development server.** Flask's built-in server is used; production
  would need a WSGI server and a separately supervised watcher.
- Cowrie is a medium-interaction honeypot. Activity inside it does not
  reflect impact on a real system.

------------------------------------------------------------------------

## Project structure

``` text
HoneyWatch/
├── dashboard/
│   ├── app.py                  # Flask API + dashboard (starts the watcher when run directly)
│   └── templates/dashboard.html
├── docs/THREAT_MODEL.md        # Threat model and security audit
├── schema/mysql.sql            # MySQL schema
├── log_watcher.py              # Real-time Cowrie log ingestion
├── parse_logs.py               # Separate batch importer
├── db_client.py                # MySQL client (SQLite only when explicitly chosen)
├── evidence_analyzer.py
├── bot_human_classifier.py
├── ai_summarizer.py
├── ai_mitigation.py
├── report_generator.py         # PDF executive report
├── seed_vm_logs.py             # Demo data for SQLite demo mode
├── database_test.py            # Session lookup helpers
├── cowrie.cfg                  # Reference Cowrie configuration (upstream placeholders only)
├── test_*.py, test_dashboard_xss.js
├── requirements.txt
└── README.md
```

------------------------------------------------------------------------

## Technology stack

**Security:** Cowrie SSH/Telnet honeypot, Kali Linux, Ubuntu,
behavioural heuristics, threat modelling

**Backend & data:** Python, Flask, MySQL, ReportLab (PDF), JSON log
processing

**AI:** local Llama 3.2 3B via Ollama (optional), deterministic evidence
analysis, constrained prompting

**Infrastructure & testing:** VirtualBox, Git/GitHub, `unittest`,
Node.js test runner

------------------------------------------------------------------------

## My contribution

HoneyWatch began as a collaborative academic cybersecurity project. My
primary contribution focuses on the **Security Intelligence / Analysis
Layer**:

- **Evidence Analyzer:** deterministic evidence extraction,
  authentication analysis, reconnaissance detection, command
  interpretation
- **Bot/Human Behavioural Classifier:** explainable 0–100 automation
  scoring with evidence thresholds
- **AI Attack Summarizer:** local Llama 3.2 3B via Ollama, a
  verified-evidence-to-LLM pipeline, prompt constraints against
  unsupported claims
- **Mitigation Engine:** rule-based defensive recommendations with no
  automatic blocking

I also carried out the subsequent engineering hardening on the
`hardening/telemetry-audit` branch: reliable ingestion, the MySQL schema
and isolated integration tests, the security audit and threat model,
data-integrity fixes, and the verification work summarised above.

### Team

- **Khushi Kothari:** Security Intelligence / Analysis, engineering
  hardening
- **Noel George Francis:** Cowrie / Honeypot Infrastructure
- **Shashank M V:** Dashboard / Monitoring Interface

------------------------------------------------------------------------

## Security & ethics

HoneyWatch is intended for controlled cybersecurity research, education
and defensive monitoring. Only perform attack simulations against
systems you own or are explicitly authorised to test. It is not a
replacement for production firewalls, IDS/IPS, SIEM or endpoint
protection.
