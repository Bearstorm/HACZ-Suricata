# HACZE SCUTELIS 0.22.0

## Začíname

1. Nainštaluj aplikáciu, spusti ju a otvor **HACZE SCUTELIS** v bočnom menu.
2. Na Prehľade sú **Prvé kroky**. Vyber sieťovú kartu. Pravidlá sa pripravia samy.
3. Zapni **Živé monitorovanie** v konfigurácii aplikácie, ulož a reštartuj ju.
4. Asi po pol hodine pozri na Prehľade **Čo SCUTELIS vidí**. Ak vidí hlavne Home Assistant, nájdeš tam, ako vidieť viac.

SCUTELIS v tomto režime iba sleduje. Nič neblokuje a nastavenia siete nemení.

## Getting started

1. Install the app, start it and open **HACZE SCUTELIS** in the sidebar.
2. The Overview shows **First steps**. Choose the network card. The rules prepare themselves.
3. Switch on **Live monitoring** in the app configuration, save and restart the app.
4. After about half an hour look at **What SCUTELIS sees** on the Overview. If it sees mostly Home Assistant, it says how to see more.

In this mode SCUTELIS only watches. It blocks nothing and does not change network settings.

## Log retention / Uchovávanie logov

Passive capture starts a new `eve.json` at 256 MiB. Once logs exceed 80 % of `log_limit_gb` (default 10 GiB), the oldest fully collected files are deleted. Alerts stay in the local database. Raw logs are excluded from app backups. `fast.log` and `stats.log` keep one previous file.

Pasívny zber začne nový `eve.json` pri 256 MiB. Keď logy presiahnu 80 % hodnoty `log_limit_gb` (predvolene 10 GiB), mažú sa najstaršie úplne spracované súbory. Upozornenia zostávajú v lokálnej databáze. Surové logy nie sú súčasťou záloh aplikácie. Pri `fast.log` a `stats.log` ostáva jeden predchádzajúci súbor.

<img src="icon.png" alt="SCUTELIS" width="80" height="80">

Intelligent Network Defense · Inteligentná ochrana siete

HACZE · hacze.com | SCUTELIS · scutelis.com

## Purpose / Účel
Default IDS mode provides passive network intrusion detection for Home Assistant OS. The app observes packets on the selected interface and reports suspicious traffic; it does not block or forward packets.

Predvolený režim IDS poskytuje pasívnu detekciu sieťových hrozieb pre Home Assistant OS. Aplikácia sleduje pakety na vybranom rozhraní a zaznamenáva podozrivú komunikáciu; pakety neblokuje ani nesmeruje.

## Clean installation / Čistá inštalácia

HACZE SCUTELIS uses Suricata as its security engine. Before manually uninstalling the previous 0.14.0 application, back up its data, settings and installation source. Verify the backup. Install SCUTELIS separately with fresh settings. Do not restore an old backup into SCUTELIS. MQTT uses `hacze/scutelis` with discovery IDs prefixed by `hacze_scutelis_`. Old retained messages and entities are not modified.

HACZE SCUTELIS využíva bezpečnostný engine Suricata. Pred ručným odinštalovaním pôvodnej aplikácie 0.14.0 zálohujte jej dáta, nastavenia a inštalačný zdroj. Overte zálohu. SCUTELIS nainštalujte samostatne s čistou konfiguráciou. Do novej aplikácie neobnovujte starú zálohu. MQTT používa `hacze/scutelis` a identifikátory s predponou `hacze_scutelis_`. Staré uchované správy ani entity sa nemenia.


Unreleased branch for an isolated amd64 HAOS test system. Back up the add-on, its data and the exact installed source. Copy the reviewed `hacze_scutelis` directory to the local add-on directory `/addons/hacze_scutelis` on a clean test system. Refresh the app store, install the local app, review permissions and start manually. Adding the public repository selects its default branch. The candidate requests host networking, NET_ADMIN, NET_RAW and Core API access even with notifications off.

Nevydaná vetva pre izolované testovacie HAOS na amd64. Zálohujte doplnok, dáta aj presnú verziu zdrojov. Na čistom testovacom systéme skopírujte skontrolovaný adresár `hacze_scutelis` do `/addons/hacze_scutelis`. Obnovte obchod s aplikáciami, nainštalujte lokálny doplnok, overte oprávnenia a spustite ho ručne. Pridanie verejného repozitára použije jeho predvolenú vetvu. Kandidát žiada sieť hostiteľa, NET_ADMIN, NET_RAW a prístup k API Core aj pri vypnutých upozorneniach.

## Settings access / Prístup k nastaveniam

Only verified Ingress administrators can save shared settings, including language and appearance. Other viewers can read status and history. If Supervisor verification fails, settings remain locked.

Spoločné nastavenia vrátane jazyka a vzhľadu môže meniť iba overený správca cez Ingress. Ostatní používatelia môžu prezerať stav a históriu. Pri neúspešnom overení Supervisora zostanú nastavenia zamknuté.

## Passive IDS / Pasívny IDS
1. Keep live_capture disabled on first startup. Check the Ingress page, rule diagnostics and offline self-test.
2. Select a physical Ethernet interface in the app UI. With multiple cards choose explicitly; automatic selection is not sufficient to authorize live capture.
3. Enable live_capture in the Home Assistant app configuration when ready. Verify the active interface and packet counters; a running process alone is not proof of traffic reception.
4. Configure rule feeds and update interval. ET Open is free; ET Pro requires a separate subscription and authentication remains experimental.
5. MQTT is optional. The Ingress UI works without a broker.

Pri prvom spustení ponechaj živý zber vypnutý. Vyber fyzickú sieťovú kartu v aplikácii a následne povoľ live_capture v konfigurácii aplikácie. Over počítadlá paketov a incidenty. Jedna karta nemusí vidieť prevádzku ostatných zariadení; pre širšie pokrytie je potrebné zrkadlenie na switchi. Nastavenia switcha aplikácia nemení.

## Safety and recovery
Host networking and NET_ADMIN/NET_RAW are required for live capture; review permissions; Supervisor assigns the Ingress port dynamically before deployment. These instructions apply to passive IDS. Keep each application’s backups separate. Restore only this app and its source if rollback is required, with separate approval. Local event logs can contain network metadata; protect backups and access. Storage protection stops capture at configured limits; check storage status. Rule update restarts the detection process and can briefly interrupt monitoring.

## Capture metrics / Štatistiky zberu

The dashboard shows recent EVE kernel counters for a capture run, loss ratio, packets/s and decoded Mbit/s where available. Rate requires two fresh samples from the same run. A loss ratio of 1% or higher triggers an informational dashboard warning, not blocking or a notification. Refresh the page to update values. IP addresses are visible only through the authenticated Ingress UI. Automatic appearance follows browser preference rather than the independent HA theme.

## Scope
Laboratory AF_PACKET detection has passed CI. HAOS runtime, permissions, Ingress, MQTT connectivity and physical network coverage require deployment verification. No guarantee of detecting every threat.

### Optional HA alerts / Voliteľné upozornenia HA

Proposed defaults for approval / Navrhované hodnoty na schválenie

| Option | Default | Range |
|---|---|---|
| ips_notifications | false | true / false |
| ips_notify_cooldown_minutes | 15 | 1–1440 per category / na kategóriu |
| ips_notify_hourly_limit | 6 | 1–60 attempts per rolling hour / pokusov za poslednú hodinu |

IPS only, verified Supervisor required. The optional worker uses the Home Assistant Core API permission and persistent notifications, independent of MQTT. Every 30 seconds it checks engine failure, storage pressure, paused or unavailable history and the newest severity 1 IPS event within two minutes. One notification ID per category. Failures count against the budget. A continuous fault is reported once after successful delivery. Short events can expire during throttling. If the rate file cannot be saved, delivery is suppressed.

Iba režim IPS s overeným Supervisorom. Voliteľné upozornenia vyžadujú oprávnenie na API Home Assistant Core a fungujú bez MQTT. Každých 30 sekúnd sa kontroluje zlyhanie enginu, kritické úložisko, pozastavená alebo nedostupná história a najnovší incident závažnosti 1 za dve minúty. Každá kategória má vlastné ID. Neúspešné pokusy sa započítavajú do limitu. Trvajúca porucha sa po úspešnom doručení neopakuje. Krátke udalosti môžu počas obmedzenia vypršať. Ak sa stav limitov nedá uložiť, správa sa neodošle.

## IPS · English

![HACZE SCUTELIS — Intelligent Network Defense](logo-en.png)

1. Keep a separate management path and a tested way to restore physical connectivity. A mirror port is suitable for IDS only. Use two dedicated physical Ethernet ports with carrier, equal MTU, no IP addresses, routes or master. GRO, GSO, TSO, TX checksumming and LRO must be off and verifiable. The add-on does not change them.
2. Select `mode: ips`, keep `live_capture: false`, set distinct `inline_a` and `inline_b`, then confirm dedication with `confirm_inline: true`. Restart only in the isolated lab. Use an administrator account via Ingress. The existing identity check requires stable Supervisor 2026.12.2 or newer. If verification fails, controls stay locked.
3. Check storage, rule download and the offline self-test. Confirm IPS start manually. Verify benign forwarding and a harmless test event. Review individual SIDs from the running snapshot, preview the complete policy, then confirm. Saved approvals and exception drafts never activate at startup.
4. Save an exception draft with one host IP and a reason. For IP + SID specify a matching approved SID. For a full host exemption leave SID empty. Review and confirm each class separately, including removals. Each confirmation replaces the entire displayed class. Remove full exemptions before changing approved SIDs. Remove scoped exceptions before withdrawing their SID.
5. Full exemptions preserve detection in both directions for supported rules. Already blocked flows may need reconnection. Unsupported rules, changed fingerprints or SID collisions reject the change. Never rely on IP alone to authenticate a device. DHCP reassignment can transfer an exemption to another host.

### Diagnostics and recovery

Compare the feed with the running snapshot and check the last update attempt. A feed update does not replace the running snapshot. Refresh the panel after each operation. Detection alone does not establish delivery. Check the final verdict and the individual rule action. Unknown means evidence is insufficient.

If validation fails the candidate is rejected. A confirmed rollback restores the previous policy. For unknown state, check the audit, process and local storage. Use emergency rule deactivation to request detection only and verify forwarding independently. **Stopping Suricata can break the inline path.** Restore independent connectivity before any stop, restart or downgrade. Acknowledge recovery only after the previous instance has exited. If needed, restore only the matching SCUTELIS backup to this application. Recheck all approvals after restart.

## IPS · Slovensky

![HACZE SCUTELIS — Inteligentná ochrana siete](logo-sk.png)

1. Pripravte oddelený prístup na správu a overený postup fyzickej obnovy spojenia. Zrkadlený port je vhodný iba pre IDS. Vyhraďte dva fyzické ethernetové porty s aktívnou linkou, rovnakým MTU, bez IP adries, trás a nadradeného rozhrania. GRO, GSO, TSO, TX checksumming a LRO musia byť overiteľne vypnuté. Doplnok ich nemení.
2. Zvoľte `mode: ips`, ponechajte `live_capture: false`, zadajte odlišné `inline_a` a `inline_b` a vyhradenie potvrďte cez `confirm_inline: true`. Reštartujte iba v izolovanom laboratóriu. Použite účet správcu cez Ingress. Kontrola identity vyžaduje stabilný Supervisor 2026.12.2 alebo novší. Pri zlyhaní overenia zostane ovládanie zamknuté.
3. Skontrolujte úložisko, aktualizáciu pravidiel a lokálny autotest. Štart IPS potvrďte ručne. Overte prenos bežnej komunikácie a neškodný testovací incident. Skontrolujte jednotlivé SID z aktívnej snímky, otvorte náhľad celej politiky a potvrďte ho. Uložené schválenia a návrhy výnimiek sa pri štarte neaktivujú.
4. Uložte návrh s jednou IP a dôvodom. Pre IP + SID zadajte zodpovedajúce schválené SID. Pri úplnej výnimke ponechajte SID prázdne. Každý typ potvrďte osobitne aj pri odstraňovaní. Potvrdenie nahrádza celý zobrazený zoznam daného typu. Pred zmenou schválení odstráňte úplné výnimky. Pred odobratím SID odstráňte jeho výnimky.
5. Úplná výnimka zachová detekciu v oboch smeroch pre podporované pravidlá. Už blokované spojenie môže vyžadovať opätovné pripojenie. Nepodporované pravidlo, zmenený odtlačok alebo kolízia SID zastaví zmenu. IP neoveruje identitu zariadenia. Po zmene pridelenia cez DHCP môže výnimku získať iný hostiteľ.

### Diagnostika a obnova

Porovnajte feed s aktívnou snímkou a skontrolujte posledný pokus o aktualizáciu. Aktualizácia feedu nevymení aktívnu snímku. Po každom zásahu obnovte stránku. Samotná detekcia nedokazuje doručenie paketu. Skontrolujte výsledný verdikt aj akciu pravidla. Neznámy stav označuje nedostatok dôkazov.

Pri zlyhaní validácie sa kandidát odmietne. Potvrdený návrat obnoví pôvodnú politiku. Pri neznámom stave skontrolujte audit, proces a úložisko. Núdzovou deaktiváciou pravidiel požiadajte o režim detekcie a nezávisle overte prenos. **Zastavenie Suricaty môže prerušiť komunikáciu.** Pred zastavením, reštartom či návratom verzie obnovte nezávislé spojenie. Obnovu potvrďte až po ukončení predchádzajúceho procesu. V prípade potreby použite iba zodpovedajúcu zálohu SCUTELIS. Po reštarte skontrolujte všetky schválenia.

## Alert list / Zoznam incidentov

Alerts with the same rule, source and destination are shown as one line with a count. The default view shows high and medium severity from the last 24 hours. Search and filters cover the newest 200,000 alerts. Hiding changes only what is displayed: alerts are still recorded and counted on Overview, and can be shown again. High severity can be hidden only for one device after a confirmation. Only administrators can hide. Plain-language explanations exist only for some rule families and are guidance, not a verdict.

Upozornenia s rovnakým pravidlom, zdrojom a cieľom sa zobrazia v jednom riadku s počtom. Predvolene sa ukazuje vysoká a stredná závažnosť za posledných 24 hodín. Hľadanie a filtre pokrývajú najnovších 200 000 incidentov. Skrytie mení iba zobrazenie: incidenty sa naďalej zaznamenávajú, rátajú sa v Prehľade a dajú sa znova zobraziť. Vysokú závažnosť možno skryť iba pre jedno zariadenie po potvrdení. Skrývať môže len správca. Zrozumiteľné vysvetlenia sú zatiaľ iba pre niektoré skupiny pravidiel a sú orientačné.

Device names: a name typed by the administrator wins, then a Home Assistant device tracker that reports an IP address, then a reverse lookup in the local DNS (usually the router). Only home network addresses are looked up. To read tracker names the app requests Home Assistant states and keeps only IP and name in memory. Typed names are stored in the app data.

Názvy zariadení: prednosť má názov zadaný správcom, potom sledovač zariadenia v Home Assistante s IP adresou, potom spätný dopyt v miestnom DNS (zvyčajne router). Vyhľadávajú sa iba adresy domácej siete. Kvôli názvom sledovačov aplikácia načíta stavy z Home Assistanta a v pamäti si ponechá iba IP a názov. Zadané názvy sa ukladajú v údajoch aplikácie.

## Devices (scanner) / Zariadenia (skener)

An administrator presses **Scan network**. The app sends one empty UDP datagram to every address of the home subnet of Home Assistant (at most a /22), which makes the system ask for the hardware address (ARP), and reads the answers. No ports are probed, nothing is logged in to and nothing is changed. It then asks Home Assistant, read only, for the name, maker, model, room and entity types of devices with a matching hardware address. The maker of other devices comes from the IEEE list in the image. The list is stored in the app data and is included in backups. Devices in other networks or VLANs and sleeping devices can be missing; phones may use a random hardware address.

Správca stlačí **Skenovať sieť**. Aplikácia pošle na každú adresu domácej podsiete Home Assistanta (najviac /22) jeden prázdny UDP paket, čím systém zistí hardvérovú adresu (ARP), a prečíta odpovede. Neskúša porty, nikam sa neprihlasuje a nič nemení. Potom sa Home Assistanta iba na čítanie opýta na názov, výrobcu, model, miestnosť a typy entít zariadení s rovnakou hardvérovou adresou. Výrobcu ostatných zariadení berie zo zoznamu IEEE v obraze. Zoznam sa ukladá v údajoch aplikácie a je súčasťou zálohy. Zariadenia v iných sieťach či VLAN a spiace zariadenia môžu chýbať; telefóny môžu používať náhodnú hardvérovú adresu.

**Automatic scan and new devices.** Off by default. When an interval is chosen on the Devices tab, the same scan runs by itself. A hardware address not seen before produces a Home Assistant notification and one event `hacze_scutelis_new_device` (data: `ip`, `mac`, `name`, `host`, `maker`, `model`, `private_address`, `in_home_assistant`, `url`). The very first scan never notifies. Phones with a random address can appear as new. Select the device in the notification to open it and decide: I know it, suspicious, or check its ports. Marking a device as suspicious is only a note; it does not disconnect it. `host` is the name the device uses in the network; the device chooses it itself, so it is a hint, not a proof. The test notification does not fire events. Alerts, names and hiding belong to the device, not to its address: SCUTELIS remembers which device had which address, from the neighbours this computer talks to. For records older than that memory it shows only the address.

**Automatické skenovanie a nové zariadenia.** Predvolene vypnuté. Po zvolení intervalu na záložke Zariadenia sa to isté skenovanie spúšťa samo. Hardvérová adresa, ktorá ešte nebola videná, vytvorí upozornenie v Home Assistante a udalosť `hacze_scutelis_new_device` (údaje: `ip`, `mac`, `name`, `host`, `maker`, `model`, `private_address`, `in_home_assistant`, `url`). Úplne prvé skenovanie neupozorňuje. Telefóny s náhodnou adresou sa môžu javiť ako nové. Kliknutím na zariadenie v upozornení ho otvoríš a rozhodneš: poznám ho, je podozrivé alebo preveriť porty. Označenie za podozrivé je iba poznámka, zariadenie neodpojí. `host` je názov, ktorý zariadenie používa v sieti; volí si ho samo, preto je to pomôcka, nie dôkaz. Skúšobné upozornenie nespúšťa udalosti. Incidenty, názvy aj skrytie patria zariadeniu, nie jeho adrese: SCUTELIS si pamätá, ktoré zariadenie malo ktorú adresu, podľa zariadení, s ktorými tento počítač komunikuje. Pri záznamoch starších než táto pamäť ukáže iba adresu.

**High severity alerts / Závažné incidenty.** Off by default, switched on in the Alerts tab. Hidden alerts are skipped and the same rule between the same two devices is announced at most once a day. Predvolene vypnuté, zapína sa na záložke Incidenty. Skryté incidenty sa preskakujú a to isté pravidlo medzi tými istými zariadeniami sa oznámi najviac raz za deň.

**Known devices and port check.** "I know this device" is remembered by hardware address. "Check common ports" opens and at once closes a TCP connection to a fixed list of ports (22, 23, 80, 443, 445, 548, 554, 631, 1883, 3389, 5000, 5001, 6053, 7000, 8009, 8123, 9100, 32400, 62078) on that one device; nothing is sent and nothing runs without a click. Use it only in your own network.

**Známe zariadenia a preverenie portov.** „Poznám toto zariadenie“ sa pamätá podľa hardvérovej adresy. „Preveriť bežné porty“ otvorí a hneď zavrie TCP spojenie na pevný zoznam portov iba toho jedného zariadenia; nič sa neposiela a nič sa nedeje bez kliknutia. Používaj to len vo vlastnej sieti.

**Requested address in alerts / Požadovaná adresa v incidentoch.** For web alerts the app keeps the newest example per rule and device pair: host, method, path and status. The query part and token-like parts of the path are not stored. Pri webových incidentoch sa uchováva posledný príklad pre pravidlo a dvojicu zariadení: server, metóda, cesta a odpoveď. Parametre a časti cesty podobné tokenom sa neukladajú.
