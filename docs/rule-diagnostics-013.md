# Historical IDS notes · 0.13.0 — rule source diagnostics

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

## Standalone interface and optional MQTT
Open HACZE SCUTELIS from the Home Assistant sidebar using Ingress. No public port or separate MQTT login is required. MQTT is optional; the local web interface and rule updater do not depend on it. The web UI supports automatic browser language (English fallback), English and Slovak. Explicit language preferences are persisted; MQTT entity labels use the preference at process startup and English in automatic mode. HA's native add-on configuration translations follow HA's own language.

The interface selector lists physical Ethernet interfaces visible to the container. A single visible interface is selected automatically in auto mode; multiple interfaces require a choice. A one-card warning explains reduced network visibility. The existing isolated container may not see physical host cards; no live capture is possible until capture architecture is separately implemented and verified.

Web feed preferences override the corresponding add-on configuration values for primary feed, additional feeds and interval. They are applied at the next scheduled update. ET Pro keys remain in Supervisor-managed options and are not copied to web preferences or displayed. Web choices are persisted under /data/status. The MQTT selector shares the same interface preference. Capture authorization is never modified by these controls.

The HTTP regression tests use a test-only authorization override to exercise form handling without a Supervisor. Actual Ingress proxy authentication and host interface visibility must still be verified on HAOS. No live capture has been enabled.
