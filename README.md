# SSH Honeypot on AWS — Attack Analysis

A real SSH honeypot running on AWS and open to the internet, plus Python code that analyzes what attackers do once they think they're in: the passwords they try, the commands they run, the malware they fetch, and where they come from.

**Status:** honeypot live since 24 Nov 2026 · collecting data · the findings below cover the first 4 weeks; the live numbers are on the dashboard.

**Live dashboard: [d2j72tlckmdtwx.cloudfront.net](https://d2j72tlckmdtwx.cloudfront.net)**, updated every 5 minutes with all-time and last-30-days numbers.

---

## Key findings

> **Snapshot: 24 Nov 2026 11:37 UTC – 22 Dec 2026 18:22 UTC (first 4 weeks).**
> The current numbers are on the [live dashboard](https://d2j72tlckmdtwx.cloudfront.net); this section is what I learned from reading the sessions. In this period: 2,443 connections from 1,292 IPs in 98 countries. My own test sessions are excluded.

- **Found within 30 minutes:** the first stranger connected at 11:37 UTC on day one, although the server's address was never published anywhere. Traffic then settled at roughly 60–110 connections a day, with peaks of 137 and 160 on 16–17 December.
- **Mostly scanners:** only 283 of 2,443 sessions (about 12%) tried to log in at all. 1,723 (70%) never even sent an SSH version string, which is typical of port scanners mapping which machines run SSH. Those that did were mostly tools, not people: Go's SSH library (331 sessions), the ZGrab internet survey scanner (66) and Python's paramiko (22). 17 sent `GET / HTTP/1.1`, web scanners trying their luck on the SSH port.
- **Where they came from:** the United States (539 connections, 22%), Argentina (192), Ukraine (184), Andorra (133) and Russia (93) lead, out of 98 countries.
- **Passwords:** the dictionary is short and predictable: `123456` (16), `admin` (15), `ubuntu` (12), `111111` (10), `root` (7) and `temppwd` (7, the default on some single-board computers). `root` was the most tried username (154 of 346 attempts), followed by `ubuntu`, `admin`, `ec2-user` (an AWS default) and `pi`.
- **Honeypot detection:** 2,820 of the 3,073 captured commands came from 42 sessions (23 from Andorra, 19 from the Netherlands) that each ran 29 to 74 scripted `printf` checks — arithmetic, process IDs, subshell variables, writing and running a tiny test script — to test whether the shell behaves like a real Linux machine before doing anything else. Another 95 sessions, almost all from Andorra, ran a single `uname` and left.
- **Files dropped:** attackers pushed 30 files over SFTP/SCP. The most common was a binary named `sshd` (18 sessions, 17 IPs, mostly from China, 11 different builds), started straight away from a hidden folder with a list of other machines to attack. Others were a small `hw` program (5 sessions) and a two-file drop into `/tmp` and `/home/pi` aimed at Raspberry Pis. Nothing used `wget` or `curl` to fetch malware.
- **One careful visitor:** on 16 December, for about an hour, two IPs tried the same unusual password for `ubuntu` 32 times, along with deliberately wrong ones. A fake shell that accepts any password is an easy giveaway. They then ran about 30 short, hand-written-looking sessions checking the cloud metadata service, sudo rights, the SSH host key and process 1's environment — the opposite of the scripted bots.
- **Attack types:** of the 196 sessions that ran commands, the classifier labels 155 as reconnaissance, 34 as other, 5 as malware download and 2 as persistence. Those last 7 are all the careful visitor above: the `curl` calls went to the cloud metadata service and `authorized_keys` was only read, not changed. Because the rules only look at typed commands, the real drops (SFTP/SCP) aren't counted as downloads.

## Charts

_Same snapshot (24 Nov – 22 Dec 2026). The live versions, plus countries and commands, are on the [dashboard](https://d2j72tlckmdtwx.cloudfront.net)._

| | |
| --- | --- |
| ![Top passwords](figures/top_passwords.png) | ![Attack types](figures/attack_types.png) |

---

## Architecture

```text
 Internet bots
      │  SSH, port 22
      ▼
┌──────────────────────────── AWS EC2 (Ubuntu 24.04) ────────────────────────────┐
│                                                                                │
│  iptables: port 22 ──► 2222        Cowrie honeypot (fake shell, fake files)    │
│                                          │                                     │
│  real admin SSH: port 22222              ▼                                     │
│  (my IP only)                     cowrie.json (one JSON event per line)        │
└───────────────────┬──────────────────────────────────────┬─────────────────────┘
                    │ shipper, every 5 min                 │ download logs
                    ▼                                      ▼
   S3 raw/ ─► Lambda (count) ─► DynamoDB          Python analysis (pandas, matplotlib)
                                   │              load ─► add country ─► classify
                                   ▼                   ─► stats & charts
                  Lambda (publish, every 5 min)
                                   │  masked, aggregated
                                   ▼
          stats.json in private S3 ─► CloudFront ─► live dashboard
```

**How it works**

1. **The trap.** [Cowrie](https://github.com/cowrie/cowrie), a medium-interaction SSH honeypot, runs on an EC2 instance. iptables redirects port 22 to Cowrie, so bots scanning the internet for SSH land in a fake Linux shell. Nothing they type actually runs.
2. **Isolation.** The real admin SSH runs on a separate port that the AWS security group opens only to my IP. The honeypot machine holds no real data or credentials.
3. **Logging.** Cowrie records every connection, login attempt, command and file download as JSON.
4. **Analysis.** The Python code loads the logs, looks up each attacker's country, labels each session by attack type, and produces the numbers and charts above.
5. **Live dashboard.** Every 5 minutes a shipper on the honeypot uploads new log lines to S3. A Lambda turns each upload into running totals in DynamoDB, and a second Lambda on a 5-minute schedule writes them to `stats.json`, masking IPs, removing URLs and dropping rare values first. The dashboard also lists the 10 latest sessions that logged in or typed commands (country, time, commands; never IPs or passwords). A static page served from a private S3 bucket through CloudFront displays it.

## Attack classification

`analysis/classify.py` gives each session that ran commands one label. The rules are checked in this order and the first match wins, so a session that downloads a miner with `curl` counts as a crypto-miner:

| Label | Matched when the commands contain |
| --- | --- |
| Crypto-miner | `xmrig`, `miner` |
| Persistence (backdoor key) | `authorized_keys` |
| Malware download | `wget`, `curl`, `tftp` |
| Reconnaissance | `uname`, `/proc/cpuinfo`, `free -m`, `whoami`, `/etc/passwd` |
| Other | none of the above (e.g. only `ls` or `exit`) |

Download attempts are also counted separately from the label, so the download share includes miner sessions.

---

## Project structure

```text
honeypot-analysis/
├── analysis/
│   ├── events.py      # pandas-free core: parse, mask, classify and count events
│   ├── load.py        # load Cowrie JSON logs into a DataFrame
│   ├── geo.py         # IP → country lookup
│   ├── stats.py       # summary statistics
│   ├── classify.py    # label sessions by attack type
│   ├── plots.py       # charts saved to figures/
│   └── make_sample.py # builds the anonymized sample from the raw logs
├── pipeline/
│   ├── ship_logs.py   # runs on the honeypot: uploads new log lines to S3 every 5 minutes
│   ├── handler.py     # AWS Lambda: new log chunks in S3 → running totals in DynamoDB
│   ├── publish.py     # AWS Lambda: totals → stats.json for the dashboard (masks IPs, drops URLs)
│   └── build.sh       # packages both Lambdas as build/lambda.zip and build/publish.zip
├── dashboard/         # the public dashboard page (static HTML, CSS and JS, no CDN)
├── data/sample/       # small anonymized sample (IPs masked)
├── figures/           # generated charts
├── setup/
│   ├── install.sh     # installs Cowrie, moves SSH to 22222, redirects port 22
│   ├── install_shipper.sh # installs the log shipper as a systemd timer on the honeypot
│   └── fetch_logs.sh  # downloads the latest logs from the honeypot
├── tests/             # pytest tests for loading, classification, counting, sampling, country lookup, the Lambdas and the shipper
└── requirements.txt
```

## Run it yourself

Requires Python 3.11+.

```bash
git clone https://github.com/thanna23/honeypot-analysis.git
cd honeypot-analysis
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Download the free [DB-IP Country Lite](https://db-ip.com/db/download/ip-to-country-lite) database and unzip it into the project root as `dbip-country-lite.mmdb`, then run from the project root. The scripts use your own Cowrie logs if you put them (`cowrie.json*`) in `data/raw/`, and the anonymized sample in `data/sample/` otherwise:

```bash
python analysis/stats.py      # connections, usernames, passwords, commands, countries
python analysis/classify.py   # attack types and download share
python analysis/plots.py      # writes the 4 charts to figures/
pytest                        # runs the tests (country tests skip without the .mmdb file)
```

Raw logs are not published. `data/sample/` holds whole attacker sessions with every IP address masked (`185.220.x.x`), so country lookups in the sample show as "Unknown". Rebuild it from your raw logs with `python analysis/make_sample.py`.

## Privacy and safety

- Only aggregated statistics and a small sample with **masked IP addresses** are published. My own test sessions are removed from the sample entirely.
- No credentials, keys or server addresses are stored in this repository.
- Values that look like someone's real secret rather than a bot's guess (for example a password for another server, tried against mine by mistake) are left out of the charts and the dashboard through a private list of hidden terms.
- The honeypot only emulates a shell: attackers can't run real commands or use it to attack other machines.

## What I'd improve next

- ~~Automate log shipping with S3 + Lambda + DynamoDB for a live dashboard~~ Done: see the [live dashboard](https://d2j72tlckmdtwx.cloudfront.net)
- Add a world map of attacker countries to the dashboard
- Define the whole infrastructure in Terraform so it deploys with one command
- Run honeypots in several AWS regions and compare attack patterns

## Tech stack

AWS EC2 · S3 · Lambda · DynamoDB · EventBridge · CloudFront · Ubuntu · Cowrie · iptables · Python · pandas · matplotlib · geoip2 · vanilla JS · pytest

## Credits
- Built with help from [Claude](https://claude.ai) (Anthropic) as a coding assistant: it helped write parts of the analysis code (classification mostly), and the setup scripts. I deployed and secured the AWS infrastructure, set up and ran the honeypot, then reviewed and ran all code myself.
- [Cowrie](https://github.com/cowrie/cowrie) SSH honeypot
- IP geolocation by [DB-IP](https://db-ip.com), licensed under CC BY 4.0
