# HACZ Suricata 0.15.0 · Release review / Kontrola vydania

Candidate only. No tag, merge, distribution or upgrade is authorized by this document.
Iba kandidát. Dokument nepovoľuje tag, zlúčenie, distribúciu ani aktualizáciu.

- [Change log / Zmeny](../hacz_suricata/CHANGELOG.md)
- [Install, configure and recover / Inštalácia, konfigurácia a obnova](../hacz_suricata/DOCS.md)
- [Policy safety and limits / Bezpečnosť a limity](ips-015.md)

## Approval checklist / Podmienky schválenia

- [ ] Verify both GitHub workflows at the exact proposed commit. / Overiť oba workflow na presnom commite kandidáta.
- [ ] Review the new Core API grant and proposed notification defaults (off, 15 minutes per category, 6 attempts/hour). / Posúdiť prístup k API Core a navrhované limity (vypnuté, 15 minút na kategóriu, 6 pokusov za hodinu).
- [ ] Verify clean installation and upgrade from backed-up 0.14.0 on isolated amd64 HAOS. Check Supervisor identity, Ingress, non-admin denial, Core API delivery on a test instance and optional MQTT failure. / Na izolovanom HAOS overiť čistú inštaláciu aj aktualizáciu zo zálohovanej 0.14.0, identitu Supervisora, Ingress, zamietnutie bežného účtu, doručenie na testovacej inštancii a výpadok MQTT.
- [ ] Check representative rule feeds, latency, throughput, storage pressure and independent management recovery in a dedicated lab. / V samostatnom laboratóriu overiť reprezentatívne feedy, latenciu, priepustnosť, nedostatok miesta a obnovu nezávislej správy.
- [ ] Obtain explicit owner approval before merging or publishing. / Pred zlúčením alebo vydaním získať výslovný súhlas vlastníka.
