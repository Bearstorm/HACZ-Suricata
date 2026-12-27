"""Read-only network interface discovery and selection. No capture is started."""
import json
import re
from pathlib import Path

WARNINGS = {
    "en": "One network card detected. Two cards are recommended for dedicated monitoring. A single card may only see host traffic, broadcast and multicast.",
    "sk": "Zistená jedna sieťová karta. Pre oddelené monitorovanie odporúčame dve karty. Jedna karta nemusí vidieť komunikáciu ostatných zariadení."
}

def discover(sysnet):
    cards = []
    for path in sorted(Path(sysnet).iterdir()):
        try:
            if path.name != "lo" and (path / "device").exists() and (path / "type").read_text().strip() == "1":
                cards.append(path.name)
        except OSError:
            continue
    return cards

def check(options, sysnet=Path("/sys/class/net")):
    language = options.get("language", "en")
    if language not in ("en", "sk"):
        language = "en"
    result = {"ready": False, "interfaces": [], "selected": None, "warning": None, "reason": "discovery_failed"}
    try:
        cards = discover(sysnet)
    except OSError:
        return result
    result["interfaces"] = cards
    if len(cards) == 1:
        result["warning"] = WARNINGS[language]
    if not cards:
        result["reason"] = "no_physical_interface_visible"
        return result
    name = options.get("capture_interface", "auto")
    if name == "auto":
        if len(cards) != 1:
            result["reason"] = "selection_required"
            return result
        name = cards[0]
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name) or name not in cards:
        result["reason"] = "invalid_interface"
        return result
    result["selected"] = name
    if options.get("mode","ids") != "ids":
        result["reason"] = "passive_capture_inhibited_by_mode"
        return result
    if options.get("live_capture", False) is not True:
        result["reason"] = "disabled"
        return result
    try:
        if (Path(sysnet) / name / "carrier").read_text().strip() != "1":
            result["reason"] = "no_carrier"
            return result
    except OSError:
        result["reason"] = "link_unavailable"
        return result
    if options.get("capture_interface", "auto") == "auto":
        result["reason"] = "explicit_interface_required"
        return result
    result["ready"] = True
    result["reason"] = "ready"
    return result

if __name__ == "__main__":
    try:
        options = json.loads(Path("/data/options.json").read_text())
        print(json.dumps(check(options), ensure_ascii=False))
    except (OSError, ValueError, TypeError, AttributeError):
        print(json.dumps({"ready": False, "reason": "invalid_options"}))
