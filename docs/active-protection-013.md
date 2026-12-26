# Active protection (0.13.0 design)
Status: design, not implemented or enabled.
- Diagnostic and IDS remain nonblocking. IPS is a separate opt-in, default off.
- A mirrored/SPAN interface cannot block original traffic. True inline IPS needs a supported traffic path (dedicated inline interfaces or an explicitly configured gateway/queue integration).
- Never automatically rewrite host routing, firewall rules, interface addresses, or bridge configuration.
- Require explicit operator approval and validated topology, dedicated management access, rule validation, resource limits, and a tested recovery path before enabling.
- Inline AF_PACKET forwarding may stop if Suricata stops. Do not promise fail-open without independently verified bypass infrastructure.
- Preserve alert-only rules as alerts. Only deliberately selected drop/reject rules enforce blocking. Do not globally convert alerts to drops.
- Provide visibility into blocked events, policy, health, and a disable control; distinguish desired state from actual enforcement.
- Test harmless synthetic traffic in isolation, false positives, rollback and resource exhaustion before deployment.
- No changes to production HA or live network are authorized by adding this design.
References: https://docs.suricata.io/en/suricata-8.0.4/ips/setting-up-ipsinline-for-linux.html
