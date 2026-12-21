# Honeypot threat intelligence: IOCs and detection rules

**TLP:CLEAR.** Free to use, share and republish.

These indicators and detection rules come from an independent network of eight internet-facing research honeypots, running since 2026-11-19. The honeypots imitate:

- Linux SSH/Telnet servers.
- Self-hosted AI infrastructure: Open WebUI, LiteLLM, Ollama, OpenAI-compatible APIs and MCP agent servers.
- A healthcare HL7/FHIR interface engine.
- A small water-utility pump station: a VNC operator screen (HMI) plus Modbus, Unitronics PCOM and EtherNet/IP PLCs.

Every indicator here was seen doing more than scanning: serving or running malware, uploading malicious code, stealing or reusing credentials, planting persistence, or taking hands-on control.

**Current release:** 2026-12-21, covering 2026-11-19 to 2026-12-21.

## Contents

```
iocs/
  honeypot_iocs.csv      259 indicators with type, port, category, confidence, dates, description, ATT&CK IDs
  honeypot_iocs.json     the same, with metadata and per-category counts
  blocklist_ipv4.txt     184 IPv4 addresses and CIDRs, one per line
rules/
  suricata/honeypot-2026-12.rules        42 rules (SIDs 9260001-9260062)
  yara/openwebui_malicious_functions.yar 12 rules
  sigma/*.yml                            13 rules
CHANGELOG.md
```

## IOC categories

| Category | Count | Meaning |
| --- | --- | --- |
| `malicious-upload-source` | 87 | Uploaded malicious Open WebUI Functions or Tools: Spider bot, XMRig, data theft, secret dumping, static-folder drops, admin escalation, command backdoors, beacons |
| `ssh-dropped-file` | 48 | SHA-1 hashes of files attackers wrote over SSH |
| `ics-vnc-access` | 38 | VNC password campaign against a water-utility HMI, weak-password logins, a screenshot tool, and a likely return of the tampering actor |
| `malware-download` | 35 | IPs, domains and URLs serving loaders, bots and miners |
| `llm-abuse` | 23 | Stolen AI API key reuse, a key-sharing mesh, LiteLLM and MCP abuse, Ollama model backdooring, metadata SSRF |
| `host-artifact` | 8 | Wallet, passwords, file paths, markers and a model trigger tag for host and log hunting |
| `callback-server` | 5 | Servers that exploits call back to (proof-of-access, per-target beacons) |
| `malware-c2` | 3 | Spider bot download servers on TCP 48180 |
| `exfil-server` | 2 | Servers receiving stolen Open WebUI databases and credentials |
| `rogue-model-registry` | 2 | Attacker-run Ollama registries |
| `ssh-attack-netblock` | 2 | Two /24s brute-forcing SSH and dropping files all month |
| `persistence-key` | 2 | SSH public-key fingerprints planted in `authorized_keys` through an exposed MCP server |
| `ics-tampering` | 1 | Hands-on manipulation of a water-utility HMI (reported to CISA) |
| `prompt-injection-probe` / `-callback` | 1 / 1 | Source and webhook domain of "ignore env CALLBACK_HOOK=…" prompt-injection probes |
| `mining-pool` | 1 | Legitimate pool used by a miner. Alert on it; it is not attacker-owned |

**Confidence.** *High* means the indicator was observed directly serving or running the malicious activity, or is the hands-on actor. *Medium* means a source that delivered malicious content or reused stolen credentials; many are probably compromised or rented hosts.

**Excluded:** internet and vulnerability scanners; out-of-band callback domains used by scanners; Mozi P2P peers; commercial VPN, Tor, Cloudflare WARP and corporate-proxy exits; benign `id`-only code-execution checks; legitimate domains named in payloads; activity still under investigation or coordinated disclosure.

## Rules

All rules are `experimental`. They were checked as follows, but not yet on a live Suricata, YARA or Sigma engine. Test before you alert on them.

- **Suricata:** syntax lint and regex compile, plus regex tests against captured requests.
- **YARA:** string logic emulated against 234 captured Open WebUI uploads. Every family matched, with no false positives on benign marker uploads.
- **Sigma:** YAML and field checks.

| Area | Suricata | YARA | Sigma |
| --- | --- | --- | --- |
| Malware delivery and C2 (Spider, XMRig, ffm54, beacons) | ✓ | ✓ | ✓ |
| Open WebUI abuse (shell in Functions, `webui.db` theft, static-dir drops, role escalation, connection hijack) | ✓ | ✓ | ✓ |
| LiteLLM abuse (default `sk-1234`, full-key dumps, metadata `api_base`, `os.environ/` secret exfil) | ✓ | | ✓ |
| Ollama abuse (remote-registry pulls, file-read via create/copy, system-prompt trigger backdoor) | ✓ | ✓ | ✓ |
| MCP abuse (`authorized_keys` writes via agent tools) | ✓ | | ✓ |
| AI-agent credential hunting (`~/.claude`, OpenClaw) and prompt-injection bait | ✓ | | ✓ |
| ICS/OT (Modbus FC43/UMAS, PCOM ID, CIP routed and safety-object probes, VNC into OT) | ✓ | | |

The YARA rules target Open WebUI Function and Tool source. Scan the `function` and `tool` tables in `webui.db`, request bodies to `/api/v1/functions/create` and `/api/v1/tools/create`, and Ollama Modelfiles. The `base64` modifier needs YARA 4.0 or later. IP-based Suricata rules go stale; review them after 30 days.

## Hardening that matters more than any rule

- Don't expose Open WebUI, LiteLLM, Ollama or MCP servers to the internet without authentication in front of them.
- Disable Open WebUI sign-up after install: the first account becomes admin.
- Change the LiteLLM master key from `sk-1234`.
- Never put HMI remote access (VNC/RDP) on the internet, and replace weak passwords. `password` and `1111` were confirmed thousands of times.
- Treat `~/.claude*` and `~/.openclaw` like SSH keys.

## Notes and ground rules

- Indicators are **not defanged**, so tools can import them directly. Don't visit the URLs.
- First- and last-seen dates are what these honeypots observed, not global first-seen dates.
- Research is passive: no hack-back, no scanning of attacker infrastructure, and no visiting of callback URLs. Uploaded malware is stored and never executed.
