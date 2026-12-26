# HACZ Suricata IDS 0.13.0 — rule source diagnostics

## Configuration
Existing 0.12.0 options and defaults are unchanged. ET Open and ET Pro are mutually exclusive. Optional free sources: oisf/trafficid, abuse.ch/sslbl-blacklist, abuse.ch/feodotracker. ET Pro requires a private subscription and remains unverified with a real key. Never publish credentials or paid rules.

## Rule diagnostics
A fresh temporary updater cache is populated by a combined online update, then each selected source is processed offline using that cache. Counts represent enabled rules in standalone updater output, including any bundled rules included by the updater, rather than raw provider totals or exact provenance. Cross-source overlap is based on (GID, SID) and depends on source order. The combined validated output is authoritative. Duplicate IDs in the combined output are distinct from overlap between standalone outputs.

The local JSON report records counts, overlap, unparsed lines, rule bytes, SHA-256 and measurement time. Rules are validated with Suricata before installation. Failed source download or validation leaves previous rules and report in place. Rules and report are replaced separately; MQTT reports mismatch instead of exposing mismatched metrics if interrupted between replacements. Report integrity checks are consistency checks, not cryptographic authentication.

## MQTT
Existing 22 sensor identifiers are unchanged. 13 additions expose report status/time, rule bytes, unique and duplicate IDs, five individual source counts and three performance metrics. Unselected sources are null, not zero. Status values: missing, invalid, mismatch, ok. An ok report describes the installed rules, not necessarily a successful latest attempted refresh.

Performance metrics: wall-clock seconds for download and diagnostics (excluding subsequent Suricata validation), child process CPU seconds and maximum child process RSS in KiB (not total container peak memory). Supervisor statistics remain the source for container CPU/RAM. All metrics are diagnostic only and do not predict live capture throughput.

## Safety and rollout
Diagnostic mode only. No live capture, host networking, inline blocking, or camera/network configuration changes. Existing 1 GiB log limit, 2 GiB database limit and free-space guard remain. Before live monitoring, separately verify capture architecture, permissions, mirror configuration, sustained resource load and rollback. Validate 0.13.0 in Home Assistant before proceeding. No live capture capability is claimed for this version.
