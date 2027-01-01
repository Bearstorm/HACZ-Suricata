# HACZE SCUTELIS · Changelog

## 0.23.0 · Unreleased / Nevydané

- More from a single network card: a new device is noticed soon after it introduces itself to the network, not only at the next automatic scan. SCUTELIS only listens for this. It works when automatic scanning is on.
- "What SCUTELIS sees" is divided by source: who is in the network, which devices ask Home Assistant for names (DNS), and whose whole connections are visible. It lists devices that do not ask and says how to see more.
- For this only home addresses and times are added to the database. As before, it keeps names only with an alert, and the temporary Suricata logs hold all of them until they are deleted.

- Viac z jednej sieťovej karty: nové zariadenie si všimne krátko po tom, ako sa v sieti ohlási, nie až pri ďalšom automatickom skenovaní. SCUTELIS pritom iba počúva. Funguje to, keď je zapnuté automatické skenovanie.
- „Čo SCUTELIS vidí“ je rozdelené podľa zdroja: kto je v sieti, ktoré zariadenia sa na názvy (DNS) pýtajú Home Assistanta a čiu celú komunikáciu vidno. Vypíše zariadenia, ktoré sa nepýtajú, a poradí, ako vidieť viac.
- Do databázy na to pribudnú iba domáce adresy a časy. Názvy v nej ako doteraz ostávajú iba pri incidente a dočasné logy Suricaty ich obsahujú všetky, kým sa nezmažú.

## 0.22.0 · Unreleased / Nevydané

- First steps on the Overview lead through choosing the network card, preparing the rules and switching on monitoring, and say what is missing. Monitoring is still switched on only in the app configuration.
- "What SCUTELIS sees" says plainly whether the capture sees most of the network, a part of it, or mostly Home Assistant, and how to see more. Only home addresses and times are stored for this, no content.
- Advice no longer expects that you run your own DNS server.
- The High severity tile lines up with the others.

- Prvé kroky na Prehľade prevedú výberom sieťovej karty, prípravou pravidiel a zapnutím sledovania a povedia, čo chýba. Sledovanie sa stále zapína iba v konfigurácii aplikácie.
- „Čo SCUTELIS vidí“ jasne povie, či zber vidí väčšinu siete, jej časť alebo hlavne Home Assistant, a ako vidieť viac. Ukladajú sa na to iba domáce adresy a časy, žiadny obsah.
- Rady už nepredpokladajú, že máš vlastný DNS server.
- Dlaždica Vysoká závažnosť je zarovnaná s ostatnými.

## 0.21.1 · Unreleased / Nevydané

- The information window under the logo shows the version of the app and uses one language.

- Informačné okno pod logom ukazuje verziu aplikácie a používa jeden jazyk.

## 0.21.0 · Unreleased / Nevydané

- Alerts about name lookups show the full name the device asked for, in the list, in the detail and in the notification about a high severity alert. The name can be searched. Alerts recorded before this update do not have it.
- Remarks of the detection engine about packets, for example wrong checksums, have their own Technical group and no longer fill Low. Recorded severity and the sensors do not change.
- Top sources on the Overview leave technical alerts out, so they show devices that did something.

- Incidenty o dopytoch na meno ukážu celý názov, na ktorý sa zariadenie pýtalo: v zozname, v detaile aj v upozornení na závažný incident. Názov sa dá hľadať. Incidenty zaznamenané pred touto aktualizáciou ho nemajú.
- Poznámky detekčného programu o paketoch, napríklad chybné kontrolné súčty, majú vlastnú skupinu Technické a už nezapĺňajú Nízku. Zaznamenaná závažnosť ani senzory sa nemenia.
- Najčastejšie zdroje na Prehľade nerátajú technické incidenty, takže ukazujú zariadenia, ktoré naozaj niečo robili.

## 0.20.3 · Unreleased / Nevydané

- Alerts, typed names and hidden alerts now belong to the device instead of its IP address. After a router change or a new address, old alerts are no longer shown under the device that has the address today.
- When it is not known who had an address, for example in records from before this update, only the address is shown.
- A device's alerts are found at every address it had.
- Questions for addresses ending in .cc, .to and .biz are shown as low severity, because ordinary services use them. The recorded severity and the sensors do not change.
- Plain explanations for questions for .cc, .to, .biz and .top, for dynamic DNS and for OpenAI.

- Incidenty, zadané názvy aj skrytia patria zariadeniu, nie jeho IP adrese. Po výmene routera alebo zmene adresy sa staré incidenty už neukážu pod zariadením, ktoré má adresu dnes.
- Keď nevedno, kto adresu mal, napríklad v záznamoch spred tejto aktualizácie, ukáže sa iba adresa.
- Incidenty zariadenia sa nájdu na každej adrese, ktorú malo.
- Dopyty na adresy s koncovkou .cc, .to a .biz sú medzi nízkou závažnosťou, lebo ich používajú bežné služby. Zaznamenaná závažnosť ani senzory sa nemenia.
- Zrozumiteľné vysvetlenia pre dopyty na .cc, .to, .biz a .top, dynamické DNS a OpenAI.

## 0.20.2 · Unreleased / Nevydané

- Items in Home Assistant notifications can be selected: they open that device or alert with buttons to decide. The events carry the same address as `url`.
- A device can be marked as suspicious. It gets a red label and its own filter. The mark does not disconnect the device.
- A name lookup that a DNS server at home passes on is one alert of the device that asked, in the list and in notifications. The detail says where it was passed on.
- Devices show the name they use in the network (from Home Assistant's DHCP discovery, otherwise from the local DNS), for example `xboxone` instead of only the maker.
- New devices are collected in one notification. It says which ones Home Assistant already has, and a device leaves it once you decide.
- A test notification can be sent from the Devices and Alerts tabs.
- Saving a name, a device decision or a hidden alert is confirmed on the page.

- Položky v upozorneniach Home Assistanta sa dajú otvoriť: ukážu dané zariadenie alebo incident s tlačidlami na rozhodnutie. Udalosti nesú rovnakú adresu ako `url`.
- Zariadenie sa dá označiť za podozrivé. Dostane červené označenie a vlastný filter. Označenie zariadenie neodpojí.
- Dopyt na meno, ktorý domáci DNS server posiela ďalej, je jeden incident zariadenia, ktoré sa pýtalo, v zozname aj v upozornení. Detail ukáže, kam išiel ďalej.
- Zariadenia ukazujú názov, ktorý používajú v sieti (z DHCP v Home Assistante, inak z miestneho DNS), napríklad `xboxone` namiesto samotného výrobcu.
- Nové zariadenia sa zbierajú v jednom upozornení. Vidno, ktoré Home Assistant už má, a po rozhodnutí z neho zariadenie zmizne.
- Zo záložiek Zariadenia a Incidenty sa dá poslať skúšobné upozornenie.
- Uloženie názvu, rozhodnutia o zariadení aj skrytia incidentu stránka potvrdí.

## 0.20.1 · Unreleased / Nevydané

- The port check shows a result card that explains what it means and offers the next step. Saving a setting is confirmed on the page.

- Preverenie portov ukáže kartu s výsledkom, ktorá vysvetlí, čo znamená, a ponúkne ďalší krok. Uloženie nastavenia stránka potvrdí.

## 0.20.0 · Unreleased / Nevydané

- Optional Home Assistant notification and event `hacze_scutelis_high_alert` for new high severity alerts (off by default).
- "I know this device" removes it from Unknown. A port check of one device, on request, helps to tell what it is.
- The IPS tab, its previews and its notifications use one language instead of both.
- Dates and times follow the page language; notifications use the language of the administrator who switched them on.

- Voliteľné upozornenie v Home Assistante a udalosť `hacze_scutelis_high_alert` pre nové závažné incidenty (predvolene vypnuté).
- „Poznám toto zariadenie“ ho vyradí z neznámych. Preverenie portov jedného zariadenia na vyžiadanie pomôže zistiť, čo to je.
- Záložka IPS, jej náhľady a upozornenia používajú jeden jazyk namiesto oboch.
- Dátumy a časy sa riadia jazykom stránky; upozornenia používajú jazyk správcu, ktorý ich zapol.

## 0.19.2 · Unreleased / Nevydané

- The Devices tab states the time of the next automatic scan without "around".

- Záložka Zariadenia uvádza čas ďalšieho automatického skenovania bez slova „okolo“.

## 0.19.1 · Unreleased / Nevydané

- The overview shows device names in the top sources, with a link to their alerts. The Devices tab says when the next automatic scan is due.

- Prehľad ukazuje pri najčastejších zdrojoch názvy zariadení s odkazom na ich incidenty. Záložka Zariadenia ukazuje, kedy bude ďalšie automatické skenovanie.

## 0.19.0 · Unreleased / Nevydané

- Optional automatic scan (every 1, 6 or 24 hours, off by default) with a Home Assistant notification and the event `hacze_scutelis_new_device` for devices not seen before. "New" now lasts 24 hours.
- The alert detail shows the requested web address (query and tokens are not stored) and many more rule families have a plain explanation.

- Voliteľné automatické skenovanie (každú 1, 6 alebo 24 hodín, predvolene vypnuté) s upozornením v Home Assistante a udalosťou `hacze_scutelis_new_device` pre zariadenia, ktoré ešte neboli videné. „Nové“ teraz platí 24 hodín.
- Detail incidentu ukazuje požadovanú webovú adresu (parametre ani tokeny sa neukladajú) a ďalšie skupiny pravidiel majú zrozumiteľné vysvetlenie.

## 0.18.4 · Unreleased / Nevydané

- The counts in the device list follow the search text.

- Počty v zozname zariadení sa riadia hľadaným textom.

## 0.18.3 · Unreleased / Nevydané

- Devices can be filtered by type. The guess from the maker is shown in the list only for unnamed devices; named ones keep it in the detail.

- Zariadenia sa dajú filtrovať podľa typu. Odhad podľa výrobcu je v zozname iba pri nepomenovaných; pri pomenovaných ostáva v detaile.

## 0.18.2 · Unreleased / Nevydané

- Many more common makers for the probable type: cameras, printers, 3D printers, alarms, NAS, network equipment, speakers, game consoles, robot vacuums, solar inverters, smart home modules. Home appliances are recognised for all common brands, not one. Tests use made-up data only.

- Oveľa viac bežných výrobcov pre pravdepodobný typ: kamery, tlačiarne, 3D tlačiarne, alarmy, NAS, sieťové prvky, reproduktory, herné konzoly, robotické vysávače, solárne meniče, prvky inteligentnej domácnosti. Domáce spotrebiče sa rozpoznajú pri všetkých bežných značkách, nie iba pri jednej. Testy používajú iba vymyslené údaje.

## 0.18.1 · Unreleased / Nevydané

- The alerts of one device no longer include addresses that only start the same way (.5 and .50).

- Unnamed devices from camera, printer and alarm makers are marked as probable. Washers and fridges are home appliances, a robot vacuum with a camera is a vacuum, placeholder maker texts are ignored.

- Scan network shows that it is working and the list refreshes when the scan ends. Buttons look pressed.

- Incidenty jedného zariadenia už neobsahujú adresy, ktoré sa iba rovnako začínajú (.5 a .50).

- Nepomenované zariadenia výrobcov kamier, tlačiarní a alarmov sa označia ako pravdepodobné. Práčka a chladnička sú domáce spotrebiče, vysávač s kamerou je vysávač, zástupné texty namiesto výrobcu sa ignorujú.

- Skenovanie siete ukazuje, že prebieha, a po skončení sa zoznam obnoví. Tlačidlá viditeľne reagujú na stlačenie.

## 0.18.0 · Unreleased / Nevydané

- New Devices tab: scan of the home network on demand, names, maker, model and room from Home Assistant, maker from the IEEE list, own names, new and silent devices. The names are also used in the alert list.

- Nová záložka Zariadenia: skenovanie domácej siete na vyžiadanie, názvy, výrobca, model a miestnosť z Home Assistanta, výrobca zo zoznamu IEEE, vlastné názvy, nové a neodpovedajúce zariadenia. Názvy sa použijú aj v zozname incidentov.

## 0.17.1 · Unreleased / Nevydané

- The alert detail opens in a window that closes on a click outside it, with Esc or with the close button.

- Detail incidentu sa otvorí v okne, ktoré sa zavrie kliknutím mimo neho, klávesom Esc alebo krížikom.

## 0.17.0 · Unreleased / Nevydané

- Alerts tab: views with counts (Important, High, Low, All, Hidden), search, period, grouping of identical alerts, plain-language explanations, hide and show again. Device names (your own, from Home Assistant trackers or the local DNS) with search by name. Narrower header on phones.

- Záložka Incidenty: zobrazenia s počtami (Dôležité, Vysoká, Nízka, Všetky, Skryté), hľadanie, obdobie, spájanie rovnakých upozornení, zrozumiteľné vysvetlenia, skrytie a vrátenie. Názvy zariadení (vlastné, zo sledovačov v Home Assistante alebo z miestneho DNS) a hľadanie podľa nich. Užšia hlavička na mobile.

## 0.16.1 · Unreleased / Nevydané

- Show the newest 50 high-severity alerts separately; the card on Overview links to them. The contact card closes on a click outside or with Esc.

- Samostatný zoznam najnovších 50 incidentov s vysokou závažnosťou; vedie naň karta v Prehľade. Kontakt sa zavrie kliknutím mimo neho alebo klávesom Esc.

## 0.16.0 · Unreleased / Nevydané

- New web page: Overview, Alerts, Rules, IPS and Settings tabs, 24-hour charts and top sources, contacts behind the logo. No scripts.

- Nová stránka: záložky Prehľad, Incidenty, Pravidlá, IPS a Nastavenia, grafy a najčastejšie zdroje za 24 hodín, kontakty po kliknutí na logo. Bez skriptov.

## 0.15.1 · Unreleased / Nevydané

- Fix the alert collector falling hours behind: it now reads until the end of the log.
- Rotate passive capture logs and add the `log_limit_gb` option (default 10 GiB). Exclude raw logs from backups.

- Oprava mnohohodinového meškania zberu upozornení: číta až po koniec logu.
- Rotácia logov pasívneho zberu a voľba `log_limit_gb` (predvolene 10 GiB). Surové logy sa nezálohujú.

## 0.15.0 · Unreleased / Nevydané

- Keep manual startup, passive IDS and live capture off by default. Add opt-in inline IPS with verified administration, exclusive engine ownership and recovery checks.
- Review exact rules, IP + SID exceptions and bidirectional host exemptions with detection. Require fresh confirmation after restart. Validate before reload and restore the previous policy on failure.
- Add local EVE history, storage and rotation status, policy audit, feed comparison and opt-in HA notifications. The manifest now requests Core API access even when alerts are off.
- **Clean install** Back up 0.14.0 before manual removal. The new slug `hacze_scutelis` has independent data and MQTT identifiers. No migration. Confirm independent management and recovery connectivity before using IPS. Stopping inline capture can interrupt traffic. See DOCS.md.

- Predvolené nastavenie zachováva ručný štart, režim IDS a vypnutý živý zber. Voliteľné IPS overuje správcu, vlastníctvo enginu a stav obnovy.
- Pravidlá, IP + SID a obojsmerné výnimky IP so zachovaním detekcie vyžadujú potvrdenie. Po reštarte treba aktiváciu potvrdiť znova. Zmena prechádza validáciou a pri chybe sa obnovuje predchádzajúca politika.
- Pridaná lokálna história EVE, stav úložiska a rotácie, audit, porovnanie feedu a voliteľné upozornenia HA. Manifest žiada prístup k API Core aj pri vypnutých upozorneniach.
- **Čistá inštalácia** Pred ručným odinštalovaním zálohujte 0.14.0. Nová aplikácia `hacze_scutelis` má samostatné dáta a MQTT identifikátory bez migrácie. Pred IPS overte nezávislú správu a postup obnovy spojenia. Zastavenie inline zberu môže prerušiť prevádzku. Pozrite DOCS.md.

---

Predecessor history / História pôvodnej aplikácie

## 0.14.0
- Enable TPACKET_V3 for passive capture.
- Add recent packet statistics, loss ratio, throughput and freshness checks.
- Display severity counts and last 50 collected alerts from read-only SQLite.
- Warn in dashboard at 1% packet loss; no active blocking.

## 0.13.3
- Add persistent automatic (browser), light and dark appearance selection.
- Style panels, tables and native form controls in both color schemes.
- Automatic mode follows browser color preference, not the independent HA profile theme.

## 0.13.2
- Use Supervisor-assigned dynamic Ingress port to avoid fixed port conflicts.

## 0.13.1
- Start diagnostic services before fetching rules on clean installations.
- Retry failed downloads without exiting the app.
- Report sanitized download stage and error category.
- Require successful offline selftest before live capture.

## 0.13.0
- Added passive live AF_PACKET capture with explicit opt-in, physical interface discovery and persistent selection.
- Added link and storage guards, capture process supervision and fresh status reporting.
- Added Ingress web UI in English and Slovak, automatic browser language and optional MQTT.
- Added configurable rule feeds and source-level diagnostics, validated updates and performance metrics.
- Retained local alert collection, SQLite storage and offline detection self-test.
- Added CI tests for live detection on isolated virtual Ethernet and stale capture state.
- Live monitoring defaults to off. No IPS blocking or automatic switch configuration.
- HAOS deployment verification is still required.

## 0.12.0
- Diagnostic deployment baseline with rule updates, local alert collection, storage protection and MQTT status.
