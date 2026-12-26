# HACZ Suricata IDS 0.14.0

## Purpose / Účel
Passive network intrusion detection for Home Assistant OS. The app observes packets on the selected interface and reports suspicious traffic; it does not block or forward packets.

Pasívna detekcia sieťových hrozieb pre Home Assistant OS. Aplikácia sleduje pakety na vybranom rozhraní a zaznamenáva podozrivú komunikáciu; pakety neblokuje ani nesmeruje.

## Getting started / Začíname
1. Keep live_capture disabled on first startup. Check the Ingress page, rule diagnostics and offline self-test.
2. Select a physical Ethernet interface in the app UI. With multiple cards choose explicitly; automatic selection is not sufficient to authorize live capture.
3. Enable live_capture in the Home Assistant app configuration when ready. Verify the active interface and packet counters; a running process alone is not proof of traffic reception.
4. Configure rule feeds and update interval. ET Open is free; ET Pro requires a separate subscription and authentication remains experimental.
5. MQTT is optional. The Ingress UI works without a broker.

Pri prvom spustení ponechaj živý zber vypnutý. Vyber fyzickú sieťovú kartu v aplikácii a následne povoľ live_capture v konfigurácii aplikácie. Over počítadlá paketov a incidenty. Jedna karta nemusí vidieť prevádzku ostatných zariadení; pre širšie pokrytie je potrebné zrkadlenie na switchi. Nastavenia switcha aplikácia nemení.

## Safety and recovery
Host networking and NET_ADMIN/NET_RAW are required for live capture; review permissions; Supervisor assigns the Ingress port dynamically before deployment. No inline forwarding or blocking. Preserve an app backup and the original local source before upgrading from 0.12.0. Restore only this app and its source if rollback is required, with separate approval. Local event logs can contain network metadata; protect backups and access. Storage protection stops capture at configured limits; check storage status. Rule update restarts the detection process and can briefly interrupt monitoring.

## Capture metrics / Štatistiky zberu

The dashboard shows recent EVE kernel counters for a capture run, loss ratio, packets/s and decoded Mbit/s where available. Rate requires two fresh samples from the same run. A loss ratio of 1% or higher triggers an informational dashboard warning, not blocking or a notification. Refresh the page to update values. The last 50 collected alerts are in insertion order, not necessarily event-time order. IP addresses are visible only through the authenticated Ingress UI. Automatic appearance follows browser preference rather than the independent HA theme.

## Scope
Laboratory AF_PACKET detection has passed CI. HAOS runtime, permissions, Ingress, MQTT connectivity and physical network coverage require deployment verification. No guarantee of detecting every threat.
