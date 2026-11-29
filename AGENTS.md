# AGENTS.md

Instructions for AI coding agents working in this repository.

## Project

An SSH honeypot (Cowrie on AWS EC2) plus Python code that analyzes its logs: passwords tried, commands run, files dropped, attacker countries. See `README.md` for architecture and findings.

## Environment

- The repo lives in WSL (Ubuntu). Run Python, pytest and git **inside WSL**, using the venv at `.venv/`.
- Run every script **from the project root**: `analysis/geo.py` opens `dbip-country-lite.mmdb` by relative path.

## Commands

```bash
source .venv/bin/activate
python analysis/stats.py      # headline numbers
python analysis/classify.py   # attack types and download share
python analysis/plots.py      # regenerates the 4 charts in figures/
pytest                        # all tests; must pass before committing
```

## Tests

- Every code change comes with tests in `tests/` (new behaviour gets a new test, bug fixes get a test that would have caught the bug).
- Run `pytest` and make sure everything passes before committing.

## Server and setup scripts (off limits)

- Do not edit `setup/install.sh` or `setup/fetch_logs.sh`.
- Do not SSH into the honeypot, run `fetch_logs.sh`, or touch anything on AWS. I fetch the logs myself; work only with what is already in `data/raw/`.

## Data and privacy (hard rules)

- Never commit `data/raw/`, `logs.tgz`, `.env`, `*.pem` or `*.mmdb` (already in `.gitignore`).
- Never write the honeypot's IP, SSH key paths with real names, or my own IPs into any tracked file. They live only in `.env` (`HONEYPOT_IP`, `MY_IPS`).
- In the README and the sample, never publish third-party IPs found in logs (attacker IPs, target lists passed to malware). Cowrie client version strings can contain the honeypot's IP, so check them before quoting.
- `data/sample/` must only contain masked IPs; rebuild it with `python analysis/make_sample.py`.
- My own test sessions are excluded via `MY_IPS`; keep it that way in every new stat.

## Updating the findings

Use the `refresh-findings` skill (`.claude/skills/refresh-findings/SKILL.md`).

## README

- Keep the first-person voice ("my IP", "I deployed"): it is my portfolio project.
- Do not change the Credits section.

## Known issues (to do later, don't fix unless asked)

- `classify.py` only counts `wget`/`curl`/`tftp` as downloads, so files pushed via SFTP/SCP (`cowrie.session.file_upload`) are missed and the download share shows 0%.

## Git

- Commit messages: short imperative subject, optional body.
- Only commit or push when asked. Don't commit unrelated files (e.g. PDFs in the root).
