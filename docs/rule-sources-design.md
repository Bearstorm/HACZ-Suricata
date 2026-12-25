# Rule source configuration — 0.12.0 design

Status: planned, not implemented.

- Default: ET Open. ET Pro is an alternative, requiring the user's own subscription. Additional sources are opt-in after compatibility and license verification.
- Store subscription credentials in Home Assistant app options using an optional password field. The Supervisor provides options through /data/options.json. This is not a guarantee of encryption at rest. Protect access and backups; support Home Assistant secret references where available.
- Never commit keys, publish them in MQTT, or include them in diagnostic output. Review updater output, subprocess arguments, generated source files, caches, and failure paths for leakage. Use restricted permissions for any necessary local credential files.
- Do not silently fall back to a different feed on authentication failure. Preserve last known good rules, validate staged rules, report sanitized errors, and avoid mixing ET Open with ET Pro.
- Test default migration, source combinations, missing/invalid credentials, redaction, offline update failure, rollback, and resource limits using dummy credentials. Real ET Pro access requires a valid user subscription.
- No live capture, network changes, or camera changes as part of this feature.
