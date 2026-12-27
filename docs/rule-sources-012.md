# Historical IDS notes · 0.12.0 — release candidate

## Configuration

- rule_feed: et/open (default) or et/pro (own paid subscription required; experimental until authorized download is verified).
- additional_sources: optional list of oisf/trafficid, abuse.ch/sslbl-blacklist, abuse.ch/feodotracker.
- update_interval_hours: integer 6–24; default 24.
- et_pro_key: optional password field, needed only for ET Pro.

ET Open and ET Pro are mutually exclusive. Credentials belong in local app options, not GitHub or public support requests. The password field does not guarantee encryption at rest. Protect local access and backups. Third-party feed licenses apply; paid rules must not be redistributed.

Existing rules are replaced only after a successful download and Suricata configuration test. An unsuccessful refresh retains the previous rules. No automatic fallback from ET Pro to ET Open is intended. Diagnostic mode only; no live capture. A zero incident count does not establish network safety.

The free feed combination has passed CI download and Suricata validation. ET Pro successful authentication has not been tested with a real subscription. Production deployment and HA option-schema validation remain pending.
