# IPS 0.15 — architecture requirements

## Standalone operation

Suricata IDS/IPS is the independent security core. MQTT, AdGuard Home and HSA are optional, independently configurable integrations, disabled or absent without preventing core operation.

- No broker, AdGuard or HSA is required for startup, packet inspection, blocking, local history, local diagnostics or local web controls.
- Integration outages, authentication failures and timeouts must not interrupt packet processing or rule management.
- MQTT discovery and publication are optional; local state and history are the source of truth.
- Integrations must use bounded operations outside the packet-processing path. No unbounded queue or retries in the core.
- No automatic blocking action may be introduced merely by enabling an integration.

## Web panel

The IPS 0.15 UI must include overview, controls, history, rules/exceptions and optional integrations. History includes explicit blocked verdicts separately from detected alerts, local retention and storage limits, event details and filters. Device names may be shown when independently available; IP addresses remain sufficient. No MQTT dependency for history.

## Acceptance

Test standalone startup, inspection, explicit blocking verdict, benign forwarding, rule deactivation, local history and shutdown without any optional integrations. Test each integration independently and under failure before claiming support. Verify local controls without MQTT and keep administrative authorization mandatory. Production activation and network changes require explicit consent.

Existing 0.14.0 production configuration and entrypoint remain untouched during experimental development.
