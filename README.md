# HACZE SCUTELIS

![HACZE SCUTELIS — Intelligent Network Defense](hacze_scutelis/logo-en.png)

[Slovenské logo · Inteligentná ochrana siete](hacze_scutelis/logo-sk.png)

SCUTELIS uses the Suricata security engine. This independent project has no official affiliation with its developers.
SCUTELIS využíva bezpečnostný engine Suricata. Ide o nezávislý projekt bez oficiálneho partnerstva s jeho vývojármi.

**Clean installation / Čistá inštalácia**
Back up the previous application before manually uninstalling it. Install SCUTELIS as a separate application. No settings, history or policies are imported.
Pred ručným odinštalovaním pôvodnej aplikácie si vytvorte zálohu. SCUTELIS nainštalujte samostatne. Nastavenia, história a politiky sa neprenášajú.

Passive network intrusion detection for Home Assistant OS (amd64). HACZE SCUTELIS observes traffic on a selected physical Ethernet interface, applies Suricata detection rules, stores security alerts locally and exposes status through Home Assistant Ingress and optional MQTT.

## 0.15.0 · Unreleased / Nevydané

This branch adds an optional inline IPS for two dedicated interfaces. It starts with detection only. Blocking requires administrator review and confirmation. **Stopping an inline engine can interrupt connectivity.** Read the [installation and recovery guide](hacze_scutelis/DOCS.md) and [technical notes](docs/ips-015.md) first.

Táto vetva pridáva voliteľný režim IPS pre dve vyhradené rozhrania. Blokovanie vyžaduje kontrolu a potvrdenie správcom. **Zastavenie inline enginu môže prerušiť spojenie.** Najprv si prečítajte [inštaláciu a obnovu](hacze_scutelis/DOCS.md) a [technické poznámky](docs/ips-015.md).

## Passive IDS features

- Passive TPACKET_V3 capture; real-world loss improvement must be measured after deployment.
- Recent capture counters, loss ratio, packet rate and decoded Mbit/s; missing or stale data is not shown as zero.
- Last 50 collected alerts from local SQLite, including severity, signature and IP addresses.
- Dynamic Supervisor Ingress port and persistent browser/light/dark appearance.


- Live AF_PACKET IDS capture, disabled by default; explicitly enable capture in the app configuration and select a physical interface in the web UI.
- Automatic interface discovery, persistent selection, link checks and guarded process restart.
- English and Slovak web UI with browser-language detection.
- ET Open, experimental ET Pro (subscription required), optional OISF Traffic ID, SSLBL and Feodo Tracker feeds; per-source rule diagnostics and validated updates.
- Local SQLite alert database, packet counters, storage limits and process supervision.
- Optional MQTT discovery and status; the web UI works without MQTT.

A single network card normally sees only traffic delivered to that host and broadcast/multicast traffic. For broader visibility, use an appropriately configured mirror/SPAN port. Passive IDS does not forward or block packets. The app does not configure switches. It requires host networking and NET_ADMIN/NET_RAW capabilities for capture. Review these permissions before enabling. The live capture process status alone does not establish packet visibility; verify counters and alerts.

CI covers image build, rule updates, offline and isolated live capture, and dashboard regression tests. SCUTELIS 0.15.0 requires separate HAOS verification. See [app documentation](hacze_scutelis/DOCS.md) and [changelog](hacze_scutelis/CHANGELOG.md).

## Licensing

New original HACZE material is subject to the [HACZE Free Use License](LICENSE). Previously MIT-licensed material remains under its original grant ([MIT notice](LICENSE-MIT)); third-party licenses remain unchanged. Private non-commercial use is free. Other uses of newly covered material require written permission from Bearstorm, subject to the license exceptions. No commercial rule subscription is included.
