# NetMonitor

A self-hosted web application for network device monitoring, configuration backup, drift comparison and configuration audit. Developed as a bachelor's thesis at Unicorn University (Software Development).

NetMonitor only reads from devices. It never changes a device configuration; that stays with the operator.

## What it does

- **Reachability monitoring.** A background thread checks every registered device once per cycle: ICMP ping first, then a TCP connection to port 22 if ping gets no answer. Each result is stored with its response time.
- **Configuration backup.** Captures `show running-config` over SSH (Netmiko) and stores each capture with a timestamp. Output that looks like a device error, or is shorter than 200 characters, is rejected.
- **Drift comparison.** Compares any two stored backups of a device and shows the added and removed lines.
- **Configuration audit.** Checks the latest backup against ten security rules for Cisco IOS and IOS XE. Eight rules follow seven recommendations of the CIS Cisco IOS XE 17.x Benchmark; two are project rules. The audit is offered only for devices registered with the Cisco IOS or Cisco IOS XE driver.
- **REST API.** Device management and read access to history, backups and drift under `/api/v1`, protected by a Bearer token.

The audit score is the share of the ten rules that passed. It is not a statement of compliance with the CIS Benchmark.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, Flask |
| Device access | Netmiko (SSH) |
| Database | SQLite (standard `sqlite3` module, no ORM) |
| Frontend | Jinja2 templates, Bootstrap 5 |
| Deployment used in the thesis | Gunicorn behind Nginx on an Oracle Cloud Always Free VM |
| Test devices | Cisco DevNet Sandbox (IOS XE) |

## Project layout

| File | Purpose |
|---|---|
| `app.py` | Flask application and web routes |
| `api.py` | REST API blueprint |
| `models.py` | Database schema, data access and input validation |
| `monitor.py` | Background reachability monitor |
| `audit.py` | Audit rules and engine |
| `drift.py` | Drift comparison engine |
| `test_audit.py` | Unit tests for the audit and drift engines |
| `wsgi.py` | Entry point for a WSGI server |
| `config.py` | Database path, polling interval, secret key |
| `templates/`, `static/` | Web interface |

## Running locally

```
pip install -r requirements.txt
python3 app.py
```

Open http://127.0.0.1:5000. On first start the application creates `netmonitor.db`, adds four sample devices and begins checking them every 60 seconds. SSH functions need a reachable Cisco device and its credentials, entered on the Edit Device page.

Environment variables:

- `NETMONITOR_API_KEY`: required for the REST API. Without it the API refuses every request.
- `NETMONITOR_SECRET_KEY`: Flask signing key. Without it a development placeholder is used.

## Tests

```
python3 test_audit.py
```

The suite needs only the Python standard library and ends with `33/33 passed`. The two engines can also be run on their built-in sample configurations with `python3 audit.py` and `python3 drift.py`.

## Known limitations

This is a thesis prototype for one trusted operator or a small team with shared access.

- SSH passwords and enable secrets are stored in plain text in the database.
- The web interface has no user accounts and no CSRF protection; the thesis deployment protects it with HTTP Basic authentication at Nginx.
- SSH host keys are not verified.
- Devices are checked one after another, so slow or unreachable devices lengthen each cycle.
- Each audit rule matches single lines of text. An incomplete capture can hide violations.

## Author

Matej Madzin, Software Development, Unicorn University
Supervisor: Ing. Ivo Milota
