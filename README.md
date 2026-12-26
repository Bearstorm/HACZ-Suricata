# HACZ Suricata IDS

Passive network intrusion detection for Home Assistant OS (amd64). HACZ Suricata observes traffic on a selected physical Ethernet interface, applies Suricata detection rules, stores security alerts locally and exposes status through Home Assistant Ingress and optional MQTT.

## Version 0.13.0

- Live AF_PACKET IDS capture, disabled by default; explicitly enable capture in the app configuration and select a physical interface in the web UI.
- Automatic interface discovery, persistent selection, link checks and guarded process restart.
- English and Slovak web UI with browser-language detection.
- ET Open, experimental ET Pro (subscription required), optional OISF Traffic ID, SSLBL and Feodo Tracker feeds; per-source rule diagnostics and validated updates.
- Local SQLite alert database, packet counters, storage limits and process supervision.
- Optional MQTT discovery and status; the web UI works without MQTT.

A single network card normally sees only traffic delivered to that host and broadcast/multicast traffic. For broader visibility, use an appropriately configured mirror/SPAN port. This app does not configure the switch, forward packets, act as an inline IPS, or actively block traffic. It requires host networking and NET_ADMIN/NET_RAW capabilities for capture. Review these permissions before enabling. The live capture process status alone does not establish packet visibility; verify counters and alerts.

GitHub Actions run 96 verified the code baseline, image build, rule updates, offline detection and live AF_PACKET detection on isolated virtual Ethernet. HAOS deployment and real network coverage still require validation. See [app documentation](hacz_suricata/DOCS.md) and [changelog](hacz_suricata/CHANGELOG.md).

## Licensing

New original HACZ material is subject to the [HACZ Free Use License](LICENSE). Previously MIT-licensed material remains under its original grant ([MIT notice](LICENSE-MIT)); third-party licenses remain unchanged. Private non-commercial use is free. Other uses of newly covered material require written permission from Bearstorm, subject to the license exceptions. No commercial rule subscription is included.
