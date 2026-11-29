---
name: refresh-findings
description: Refresh the README "Key findings" and "Charts" sections with the latest numbers from the honeypot logs in data/raw/. Use when asked to update the README findings, figures, numbers or snapshot.
---

# Refresh the README findings

Updates the snapshot in `README.md` from the logs already in `data/raw/`. Never fetch logs or touch the server: if the logs look stale, tell me and stop.

## 1. Run the analysis (inside WSL, from the project root)

```bash
wsl.exe -d Ubuntu -- bash -lc 'cd ~/honeypot-analysis && source .venv/bin/activate && python analysis/stats.py && python analysis/classify.py && python analysis/plots.py'
```

`plots.py` rewrites the 4 PNGs in `figures/`.

## 2. Collect the extra numbers the scripts don't print

```bash
wsl.exe -d Ubuntu -- bash -lc 'cd ~/honeypot-analysis && source .venv/bin/activate && python - <<EOF
import sys; sys.path.insert(0, "analysis")
import pandas as pd
from load import load_events
from geo import country
pd.set_option("display.width", 200); pd.set_option("display.max_colwidth", 100)
df = load_events()
conns = df[df.eventid == "cowrie.session.connect"]
logins = df[df.eventid.str.startswith("cowrie.login")]
print("range:", df.timestamp.min(), "->", df.timestamp.max())
print("sessions:", df.session.nunique(),
      "| tried login:", logins.session.nunique(),
      "| no version string:", df.session.nunique() - df[df.eventid == "cowrie.client.version"].session.nunique())
print("countries:", conns.src_ip.map(country).nunique())
print("logins:", len(logins), "| accepted:", (df.eventid == "cowrie.login.success").sum())
print(conns.groupby(conns.timestamp.dt.date).size())
print(df[df.eventid == "cowrie.client.version"].version.value_counts().head(8))
up = df[df.eventid.isin(["cowrie.session.file_upload", "cowrie.session.file_download"])]
print(up[["eventid", "timestamp", "filename", "destfile", "url"]].to_string())
cmds = df[df.eventid == "cowrie.command.input"]
for s, g in cmds.groupby("session"):
    print("---", s, country(g.src_ip.iloc[0]), g.timestamp.min(), len(g), "commands")
    print(g.input.str.slice(0, 100).head(8).to_string())
EOF'
```

Read the command sessions to describe what the bots actually did (recon, honeypot checks, malware drops), not just the labels from `classify.py`.

## 3. Update README.md

Change these together so they stay consistent:

- the **Status** line near the top
- the **snapshot** date range (UTC) in the Key findings quote
- the **metrics table**
- the **findings bullets** (exposure time, scanners vs logins, countries, client tools, passwords, what commands showed, malware drops, attack types)
- the **Charts** caption and table (all 4 figures)

Keep the first-person voice. Don't change the Credits section or anything outside these two sections unless asked.

## 4. Privacy check before finishing

Check the README diff (`git diff README.md`) for:

- attacker IPs or target IPs (for example, IP lists passed to malware)
- the honeypot's own IP: client version strings like `MGLNDD_<ip>_22` contain it, so never quote them raw
- my own IPs, key names, or anything from `.env`

Only country names, counts, usernames, passwords and generic command text may be published.

## 5. Look at the charts and report

Open `figures/top_passwords.png` and `figures/attack_types.png` to confirm they match the new numbers. Then summarize the new headline numbers for me. Don't commit: I review first and say when to commit.
