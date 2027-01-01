"""First steps on the Overview. Shows what is missing; it never switches monitoring on by itself."""
from pathlib import Path

REASONS = {
    "no_carrier": ("The network card has no signal. Check the cable.", "Sieťová karta nemá signál. Skontroluj kábel."),
    "link_unavailable": ("The network card is switched off.", "Sieťová karta je vypnutá."),
    "no_physical_interface_visible": ("No network card was found.", "Nenašla sa žiadna sieťová karta."),
    "invalid_interface": ("The selected card no longer exists. Choose another one.", "Vybraná karta už neexistuje. Vyber inú."),
    "storage_limit": ("There is not enough free space for records.", "Na záznamy nie je dosť voľného miesta."),
    "selftest_required": ("The start test has not passed yet.", "Skúška po štarte ešte neprešla."),
    "missing_rules": ("The detection rules are not ready yet.", "Pravidlá ešte nie sú pripravené."),
    "retry_wait": ("Monitoring stopped and will try again in a minute.", "Sledovanie sa zastavilo a o minútu sa skúsi spustiť znova."),
}


def cards(names, sysnet="/sys/class/net", preferred=None):
    """[(name, cable connected or None, wireless, used by Home Assistant)]"""
    result = []
    for name in names:
        path = Path(sysnet) / name
        try:
            cable = (path / "carrier").read_text().strip() == "1"
        except OSError:
            cable = None
        result.append((name, cable, (path / "wireless").exists(), name == preferred))
    return result


def steps(root, found, selected, live, capture):
    """Which of the three steps are done: card, rules, monitoring."""
    rules = Path(root) / "rules/suricata.rules"
    return (selected in [c[0] for c in found],
            rules.is_file() and rules.stat().st_size > 0 and (Path(root) / "last_selftest").is_file(),
            bool(live and capture.get("live_capture")))


def render(t, e, done, found, selected, live, reason, token=""):
    def about(card):
        name, cable, wireless, used = card
        notes = [t("Wi-Fi, not suitable", "Wi-Fi, nevhodná")] if wireless else [t("cable connected", "kábel pripojený") if cable else t("no signal", "bez signálu")]
        return name + " · " + ", ".join(notes + ([t("used by Home Assistant", "používa ju Home Assistant")] if used else []))

    def step(number, finished, title, body):
        return ("<li" + (' class="muted"' if finished else "") + "><b>" + ("✓ " if finished else "") + title + "</b>" + body + "</li>")

    chosen = next((c for c in found if c[0] == selected), None)
    if not found:
        first = "<p>" + t(*REASONS["no_physical_interface_visible"]) + "</p>"
    elif chosen:
        first = "<p>" + e(about(chosen)) + "</p>"
    elif token:
        best = next((c[0] for c in found if c[3] and not c[2]), next((c[0] for c in found if c[1] and not c[2]), found[0][0]))
        first = ("<p>" + t("Choose the card with the cable from your switch or router. If you have only one, choose that one.",
                           "Vyber kartu, do ktorej ide kábel zo switcha alebo routera. Ak máš iba jednu, vyber tú.") + "</p>"
                 '<form class="filters" method="post" action="./setup"><input type="hidden" name="token" value="' + e(token) + '"><select name="interface" aria-label="'
                 + t("Network card", "Sieťová karta") + '">' + "".join('<option value="' + e(c[0]) + '"' + (" selected" if c[0] == best else "") + ">" + e(about(c)) + "</option>" for c in found)
                 + '</select><button type="submit">' + t("Use this card", "Použiť túto kartu") + "</button></form>")
    else:
        first = "<p>" + t("An administrator has to do this.", "Toto musí urobiť správca.") + "</p>"
    second = "" if done[1] else "<p>" + t("This happens by itself and can take a few minutes. It needs the internet.",
                                          "Prebieha to samo a môže to trvať niekoľko minút. Treba pripojenie na internet.") + "</p>"
    if done[2]:
        third = ""
    elif not live:
        third = ("<ol><li>" + t("In Home Assistant open Settings → Apps (Add-ons in older versions) → HACZE SCUTELIS → Configuration.",
                                "V Home Assistante otvor Nastavenia → Aplikácie (v starších verziách Doplnky) → HACZE SCUTELIS → Konfigurácia.") + "</li><li>"
                 + t("Switch on Live monitoring and save.", "Zapni Živé monitorovanie a ulož.") + "</li><li>"
                 + t("Restart the app when Home Assistant offers it.", "Reštartuj aplikáciu, keď to Home Assistant ponúkne.") + "</li></ol><p class=\"muted\">"
                 + t("It is switched on there on purpose, so that nobody starts watching the network without the administrator. SCUTELIS only watches, it does not block anything.",
                     "Zapína sa to tam zámerne, aby sledovanie siete nikto nespustil bez správcu. SCUTELIS iba sleduje, nič neblokuje.") + "</p>")
    else:
        third = "<p>" + t(*REASONS.get(reason, ("It is switched on and will start once the steps above are done. This can take a few minutes.",
                                                 "Je zapnuté a spustí sa, keď budú hotové kroky vyššie. Môže to trvať niekoľko minút."))) + "</p>"
    return ('<section class="box" id="setup"><h3>' + t("First steps", "Prvé kroky") + ' <span class="muted">' + str(sum(done)) + "/3</span></h3><ol class=\"steps\">"
            + step(1, done[0], t("Choose the network card", "Vyber sieťovú kartu"), first)
            + step(2, done[1], t("Prepare the detection rules", "Príprava pravidiel"), second)
            + step(3, done[2], t("Switch on monitoring", "Zapni sledovanie"), third) + "</ol></section>")
