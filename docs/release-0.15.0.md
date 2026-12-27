# HACZE SCUTELIS 0.15.0 · Release review / Kontrola vydania

Candidate only. No tag, merge, distribution or upgrade is authorized by this document.
Iba kandidát. Dokument nepovoľuje tag, zlúčenie, distribúciu ani aktualizáciu.

- [Change log / Zmeny](../hacze_scutelis/CHANGELOG.md)
- [Install, configure and recover / Inštalácia, konfigurácia a obnova](../hacze_scutelis/DOCS.md)
- [Policy safety and limits / Bezpečnosť a limity](ips-015.md)

## Approval checklist / Podmienky schválenia

- [ ] Verify both GitHub workflows at the exact proposed commit. / Overiť oba workflow na presnom commite kandidáta.
- [ ] Review the new Core API grant and proposed notification defaults (off, 15 minutes per category, 6 attempts/hour). / Posúdiť prístup k API Core a navrhované limity (vypnuté, 15 minút na kategóriu, 6 pokusov za hodinu).
- [ ] Verify a clean installation with independent data after backing up and manually removing 0.14.0 on isolated amd64 HAOS. Check Supervisor identity, Ingress, non-admin denial, Core API delivery on a test instance and optional MQTT failure. / Na izolovanom HAOS overiť čistú inštaláciu so samostatnými dátami po zálohe a ručnom odinštalovaní 0.14.0, identitu Supervisora, Ingress, zamietnutie bežného účtu, doručenie na testovacej inštancii a výpadok MQTT.
- [ ] Check representative rule feeds, latency, throughput, storage pressure and independent management recovery in a dedicated lab. / V samostatnom laboratóriu overiť reprezentatívne feedy, latenciu, priepustnosť, nedostatok miesta a obnovu nezávislej správy.
- [ ] Obtain explicit owner approval before merging or publishing. / Pred zlúčením alebo vydaním získať výslovný súhlas vlastníka.
