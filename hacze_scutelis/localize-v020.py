"""One language on the IPS pages.

The IPS modules write their texts either in both languages or in one. This turns
their HTML into the language of the page. Texts are matched together with the
markup around them where they are short, so device data is never translated.
"""
import re
import runpy
from pathlib import Path

dates = runpy.run_path(str(Path(__file__).with_name("dates-v020.py")))

# (text as written, English, Slovak)
TEXTS = []


def _add(source, en, sk):
    TEXTS.append((source, en, sk))


def _pair(sk, en, order="sk"):
    _add(sk + " / " + en if order == "sk" else en + " / " + sk, en, sk)


def _wrap(open_, close, sk, en, source=None):
    _add(open_ + (source or sk) + close, open_ + en + close, open_ + sk + close)


for sk, en in (
        ("Ovládanie IPS nedostupné</p>", "IPS controls unavailable</p>"),
        ("Stav IPS neznámy</p>", "IPS status unknown</p>"),
        ("História IPS nedostupná</p>", "IPS history unavailable</p>")):
    _add("<p>" + en[:-4] + " / " + sk, "<p>" + en, "<p>" + sk)

for sk, en in (
        ("Deaktivovať blokovanie pravidlami", "Disable blocking"),
        ("Zastaviť IPS (môže prerušiť sieť)", "Stop IPS (may interrupt traffic)"),
        ("Potvrdiť obnovu bez štartu", "Acknowledge recovery without starting"),
        ("Aktivovať IPS", "Start IPS"),
        ("Deaktivácia pravidiel nie je fyzický bypass.", "Rule deactivation is not physical bypass."),
        ("Vypnúť blokovanie", "Disable blocking"),
        ("Povoliť blokovanie", "Enable blocking"),
        ("Potvrdzujem uvedené zmeny", "I confirm these changes"),
        ("Použiť politiku", "Apply policy"),
        ("Dôvod", "Reason"),
        ("Správa pripravených výnimiek", "Manage exception drafts"),
        ("Uloženie ani odstránenie návrhu nemení aktívnu politiku IPS.", "Saving or deleting a draft does not change active policy."),
        ("Úplná výnimka IP z blokovania", "Full IP blocking exemption"),
        ("IP adresa", "IP address"),
        ("Uložiť iba návrh, bez aktivácie", "Save draft only"),
        ("Pridať návrh výnimky", "Add draft"),
        ("Uložené schválenie neznamená aktívne blokovanie.", "Saved approval does not imply active blocking."),
        ("Obnoviť SID", "Restore SID"),
        ("Skontrolovať obnovenie schválení", "Review restoration"),
        ("Aktívne výnimky IP + SID", "Active IP + SID exemptions"),
        ("Aktívne úplné výnimky IP", "Active host exemptions"),
        ("Skontrolovať zmeny výnimiek IP + SID", "Review IP + SID changes"),
        ("Skontrolovať úplné výnimky IP", "Review host exemptions"),
        ("Už blokované spojenie môže vyžadovať nové pripojenie.", "Previously blocked flows may need reconnection."),
        ("Úplné výnimky IP sa nemenia.", "Host exemptions stay unchanged."),
        ("Nahradiť všetky úplné výnimky IP", "Replace all host exemptions"),
        ("Nahradiť všetky aktívne výnimky IP + SID", "Replace all IP + SID exemptions"),
        ("Odstrániť všetky aktívne výnimky IP + SID", "Remove all IP + SID exemptions"),
        ("Potvrdiť zmenu", "Confirm change"),
        ("Akcia pravidla", "Rule action"),
        ("Verdikt", "Final action"),
        ("Zablokované", "Blocked"),
        ("Detekované", "Detected"),
        ("Validácia zlyhala", "Validation failed"),
        ("Reload zlyhal, návrat potvrdený", "Reload failed, rollback confirmed"),
        ("Návrat nepotvrdený", "Rollback failed"),
        ("Stav nepotvrdený", "Unconfirmed"),
        ("Aplikovaná", "Applied"),
        ("Spustená detekcia", "Detection started"),
        ("Štart zlyhal", "Start failed"),
        ("Blokovanie vypnuté", "Blocking off"),
        ("Bez zmeny", "Idle"),
        ("Proces", "Engine"),
        ("Politika", "Policy"),
        ("Posledná operácia", "Last operation"),
        ("Posledné uloženie", "Last save"),
        ("Aktívne SID", "Active SIDs"),
        ("Voľné MiB", "Free MiB"),
        ("História a rotácia", "History and rotation"),
        ("Zápis pozastavený", "Logging paused"),
        ("Pokus o aktualizáciu", "Update attempt"),
        ("Posledná úspešná aktualizácia", "Last successful update"),
        ("Feed a aktívna snímka", "Feed vs active snapshot"),
        ("Zhodné", "Same"),
        ("Rozdielne", "Different"),
        ("Diagnostika IPS", "IPS diagnostics"),
        ("Katalóg pravidiel nedostupný", "Rule catalog unavailable"),
        ("Najprv zaškrtni potvrdenie", "Tick the confirmation first")):
    _pair(sk, en)
_pair("Neznáme", "Unknown")
_add("Potvrdzujem: / I confirm ", "I confirm: ", "Potvrdzujem: ")
_add("Vyhľadať / Search pravidlo alebo SID / Search rule or SID", "Search rule or SID", "Vyhľadať pravidlo alebo SID")
_add("Vyhľadať / Search", "Search", "Vyhľadať")
_add("Pravidlá / Rules", "Rules", "Pravidlá")
_add("Náhľad zmien IPS / Policy preview", "Policy preview", "Náhľad zmien IPS")
_add("Začnú blokovať: / Start blocking ", "Start blocking: ", "Začnú blokovať: ")
_add("Prestanú blokovať: / Stop blocking ", "Stop blocking: ", "Prestanú blokovať: ")
_add("Zrušiť / Cancel", "Cancel", "Zrušiť")
_add("Skontrolovať vybrané zmeny / Review changes", "Review changes", "Skontrolovať vybrané zmeny")
_add("Výnimky / Exceptions", "Exceptions", "Výnimky")
_add("Typ výnimky / Type ", "Exception type ", "Typ výnimky ")
_add("SID (pri bypasse ponechaj prázdne) / Leave SID empty for a host exemption",
     "SID (leave empty for a host exemption)", "SID (pri výnimke celej IP ponechaj prázdne)")
_add("Odstrániť návrh / Remove draft", "Remove draft", "Odstrániť návrh")
_add("Uložené schválenia pravidiel / Saved approvals", "Saved approvals", "Uložené schválenia pravidiel")
_add(" / Vyžaduje kontrolu: ", " · Needs review: ", " · Vyžaduje kontrolu: ")
_add("Žiadne / None", "None", "Žiadne")
_add("Vypne blokovanie pre všetky uvedené SID v oboch smeroch. Detekcia zostane aktívna. "
     "Disables blocking for all listed SIDs in both directions. Detection remains active.",
     "Disables blocking for all listed SIDs in both directions. Detection remains active.",
     "Vypne blokovanie pre všetky uvedené SID v oboch smeroch. Detekcia zostane aktívna.")
_add("Teraz / Current", "Current", "Teraz")
_add("Po potvrdení / Proposed", "Proposed", "Po potvrdení")
_add("Späť bez zmeny / Cancel", "Back without changes", "Späť bez zmeny")
_add("Späť / Cancel", "Back", "Späť")
_add("Potvrdiť / Confirm", "Confirm", "Potvrdiť")
_add("Výnimky nedostupné / Exception drafts unavailable", "Exception drafts unavailable", "Výnimky nedostupné")
_add("Posledných 50 zásahov / Last 50 actions", "Last 50 actions", "Posledných 50 zásahov")
_add("Pred / Before", "Before", "Pred")
_add("Po / After", "After", "Po")
_add("Výsledok / Outcome", "Outcome", "Výsledok")
_add("Configuration unavailable / Konfigurácia nedostupná", "Configuration unavailable", "Konfigurácia nedostupná")

# Texts written in one language only.
for tags, sk, en in (
        (("<p>Stav IPS: ", ""), "Zastavený", "Stopped"),
        (("<p>Stav IPS: ", ""), "Detekcia", "Detection"),
        (("<p>Stav IPS: ", ""), "Blokovanie", "Blocking"),
        (("<p>Stav IPS: ", ""), "Neznámy", "Unknown"),
        (("<p>", ": "), "Blokovacie pravidlá", "Blocking rules"),
        (("<p>", "</p>"), "Úložisko: kritický stav – zmeny politiky sú obmedzené.", "Storage is critical – policy changes are limited."),
        (("<p>", "</p>"), "Aktívna politika nepotvrdená. Skontrolujte IPS; núdzová deaktivácia zostáva dostupná.",
         "The active policy is not confirmed. Check IPS; emergency deactivation stays available."),
        (("<p>", "</p>"), "Vyžaduje sa kontrola obnovy IPS.", "IPS recovery needs to be checked."),
        (("<p>", ": "), "Ovládanie IPS nedostupné", "IPS controls unavailable"),
        (("<p>", "</p>"), "Najviac 50 výsledkov. Označ pravidlá, ktoré chceš zmeniť. Najprv sa zobrazí náhľad.",
         "At most 50 results. Tick the rules you want to change. A preview comes first."),
        ((" — ", "</summary>"), "Blokovanie", "Blocking"),
        ((" — ", "</summary>"), "Detekcia", "Detection"),
        (("<p>", ": "), "Celkový počet blokovacích pravidiel po zmene", "Blocking rules after the change"),
        (("<p>", "</p>"), "Pripravené výnimky – nie sú aplikované do bežiacej Suricaty.", "Drafted exceptions – not applied to the running Suricata."),
        (("<p>", "</p>"), "Výnimka IP vypína blokovanie v oboch smeroch. Detekcia zostáva aktívna.",
         "An IP exception turns blocking off in both directions. Detection stays active."),
        (("<p>", "</p>"), "Žiadne uložené výnimky.", "No saved exceptions."),
        (("<th>", "</th>"), "Typ", "Type"),
        (("<th>", "</th>"), "Kontrola", "Check"),
        (("<td>", "</td>"), "Úplná výnimka IP z blokovania", "Full IP blocking exemption"),
        (("<td>", "</td>"), "Pravidlo nezmenené", "Rule unchanged"),
        (("<td>", "</td>"), "Pravidlo zmenené – kontrola nutná", "Rule changed – review needed"),
        (("<td>", "</td>"), "Pravidlo chýba", "Rule missing"),
        (("<td>", "</td>"), "Vyžaduje samostatné potvrdenie", "Needs its own confirmation"),
        (("<td>", "</td>"), "Neznámy stav", "Unknown state"),
        (("<td>", "</td>"), "Neznámy", "Unknown"),
        (("<p>", "</p>"), "Pre výnimku celého pravidla použite existujúcu správu blokovacích pravidiel.",
         "To exempt a whole rule, use the blocking rules above."),
        (("<p>", ": "), "Nezmenené", "Unchanged"),
        ((" — ", "</p>"), "Nezmenené", "Unchanged"),
        ((" — ", "</p>"), "Vyžaduje kontrolu", "Needs review"),
        (("<p>", "</p>"), "Vyber nezmenené schválenia na obnovenie cez existujúci náhľad politiky.",
         "Pick unchanged approvals to restore them through the policy preview."),
        (("<p>", "</p>"), "Žiadne výnimky IP + SID", "No IP + SID exemptions"),
        (("<p>", "</p>"), "Aktívne výnimky IP + SID nie sú dostupné.", "Active IP + SID exemptions are not available."),
        (("<h2>", "</h2>"), "Náhľad výnimiek IP + SID", "IP + SID exemption preview"),
        (("<p>", "</p>"), "Bez zmien", "No changes"),
        (("<p>", "</p>"), "Žiadne zodpovedajúce udalosti IPS", "No matching IPS events"),
        (("<th>", "</th>"), "Čas", "Time"),
        (("<th>", "</th>"), "Výsledok", "Result"),
        (("<th>", "</th>"), "Zdroj", "Source"),
        (("<th>", "</th>"), "Cieľ", "Destination"),
        (("<th>", "</th>"), "Pravidlo", "Rule"),
        (("<th>", "</th>"), "Závažnosť", "Severity"),
        (("<p>", ": "), "Protokol", "Protocol"),
        (("<p>", ": "), "Zdrojový port", "Source port"),
        (("<p>", ": "), "Cieľový port", "Destination port"),
        (("<p>", ": "), "Kategória", "Category"),
        (('#ips">', "</a>"), "Vyhľadať pravidlo", "Find the rule"),
        (("<p>", "</p>"), "Uložené schválenia nedostupné", "Saved approvals unavailable")):
    _wrap(*tags, sk, en)
for text, en, sk in (("Exit", "Exit code", "Návratový kód"), ("Time", "Time", "Čas"), ("Admin ID", "Admin ID", "ID správcu"),
                     ("Action", "Action", "Zásah")):
    _add("<th>" + text + "</th>", "<th>" + en + "</th>", "<th>" + sk + "</th>")
for value, sk in (("stopped", "zastavený"), ("running", "beží"), ("exited", "ukončený"), ("unknown", "neznámy"),
                  ("detection", "detekcia"), ("blocking", "blokovanie")):
    _add("<td>" + value + "</td>", "<td>" + value + "</td>", "<td>" + sk + "</td>")
_add("<p>Náhľad nie je dostupný. Skontrolujte schválenia SID a obnovte stránku.", "<p>Preview unavailable. Check the SID approvals and reload the page.",
     "<p>Náhľad nie je dostupný. Skontrolujte schválenia SID a obnovte stránku.")
_add("Náhľad nie je dostupný. Skontrolujte schválenia SID a obnovte stránku.", "Preview unavailable. Check the SID approvals and reload the page.",
     "Náhľad nie je dostupný. Skontrolujte schválenia SID a obnovte stránku.")

# Longest first, so a short text never cuts a longer one apart.
TEXTS.sort(key=lambda item: len(item[0]), reverse=True)
PATTERN = re.compile("|".join(re.escape(source) for source, _, _ in TEXTS))
STAMP = re.compile(r"(?<=<td>)\d{4}-\d\d-\d\dT\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?(?=</td>)")


def localize(html, slovak):
    """The same HTML in one language."""
    table = {source: (sk if slovak else en) for source, en, sk in TEXTS}
    result = PATTERN.sub(lambda match: table[match.group(0)], html)
    return STAMP.sub(lambda match: dates["day_time"](match.group(0).replace("Z", "+00:00"), slovak), result)
