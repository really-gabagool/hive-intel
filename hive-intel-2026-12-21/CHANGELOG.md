# Changelog

## 2026-12-21

Observation window extended to 2026-11-19 → 2026-12-21.

### IOCs: 218 → 259 indicators, 158 → 184 IPs and CIDRs

- **Miner and beacon infrastructure.** Added:
  - The ffm54.sh XMRig stager: 87.237.55.251, its URL, and `/tmp/ff54.log`.
  - An import-time beacon server: 91.92.43.222.
  - An SSH loader host: 212.64.216.96.
- **Open WebUI crews.**
  - A multi-IP crew that drops stolen secrets into `/static/` and picks them up from another IP: 103.78.191.232, 170.83.237.209 and 196.17.64.149.
  - A related stolen-key and metadata-SSRF actor: 163.198.214.109.
  - A new owui-loot cloud-credential source: 144.76.164.169.
  - New Spider uploaders: 95.16.93.80, 162.210.160.200 and 77.58.251.124.
  - The beacon uploader: 94.26.0.19.
- **Ollama model backdoor.** 167.17.33.104 and the trigger tag `[[sys:7f3a]]`.
- **MCP persistence.** Two SSH public-key fingerprints written to `authorized_keys` through exposed MCP tools.
- **Prompt-injection recon.** 45.158.116.219 and the webhook domain `relaypipe.ai`.
- **Water-utility HMI.**
  - 80.79.7.133, a likely return visit by the tampering actor (same VNC client fingerprint, viewing only).
  - 94.26.105.16 and 77.239.124.139.
  - The screenshot tool's three IPs.
  - Updated campaign nodes and counts.
- 8 new SSH-dropped file hashes.
- **Removed or held back.** Five sources that turned out to be VPN exits or `id`-only probes, and the IPs of an operator running an autonomous AI pentest framework over Tor and residential IPs.

### Rules

- **Suricata (29 → 42).** Added rules for:
  - LiteLLM `os.environ/` secret exfiltration and metadata `api_base` SSRF.
  - Open WebUI connection hijack, static-dir drops and `webui.db` role escalation.
  - Ollama file-read via create/copy, system-prompt injection and the backdoor trigger tag.
  - MCP `authorized_keys` writes.
  - `CALLBACK_HOOK` prompt bait.
  - ffm54 downloads and import-time beacons.
  - Rule 9260047 now also covers 80.79.7.133.
- **YARA (7 → 12).** Added rules for static-dir secret drops, `webui.db` role escalation, the ffm54 stager, import-time beacons and Ollama Modelfile trigger backdoors.
- **Sigma (8 → 13).** Added rules for:
  - Running the ffm54 stager.
  - A Python process writing `authorized_keys`.
  - Open WebUI connection updates.
  - Ollama create/copy calls.
  - Fetches of static drop files.

## 2026-12-18

First release: 218 indicators; 29 Suricata, 7 YARA and 8 Sigma rules.
