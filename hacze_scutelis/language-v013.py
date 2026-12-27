"""Language negotiation without additional HA permissions."""
def resolve(preference="auto", accept_language=""):
    if preference in ("en", "sk"):
        return preference
    weighted = []
    for index, part in enumerate(accept_language[:2048].split(",")[:32]):
        tag, *params = part.strip().split(";")
        try:
            q = next((float(p.strip()[2:]) for p in params if p.strip().startswith("q=")), 1.0)
        except ValueError:
            continue
        if 0 < q <= 1:
            weighted.append((-q, index, tag.lower().split("-")[0]))
    for _, _, tag in sorted(weighted):
        if tag in ("en", "sk"):
            return tag
    return "en"
