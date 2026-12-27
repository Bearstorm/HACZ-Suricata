"""Offline IPS controls renderer; not registered with the production dashboard."""
import html

def render(status, principal, csrf, *, enabled=False, deactivate_available=False):
    if enabled is not True or not isinstance(principal,dict) or principal.get("verified") is not True or principal.get("admin") is not True or not isinstance(principal.get("id"),str) or not principal["id"] or not isinstance(csrf,str) or not csrf:
        return "<p>IPS controls unavailable / Ovládanie IPS nedostupné</p>"
    if not isinstance(status,dict) or not isinstance(status.get("process"),dict) or type(status.get("recovery_required")) is not bool:
        return "<p>IPS status unknown / Stav IPS neznámy</p>"
    state=status["process"].get("state")
    recovery=status["recovery_required"]
    policy=status.get("policy_state","unknown")
    approved=status.get("approved_rules")
    labels={"stopped":"Zastavený","detection":"Detekcia","blocking":"Blokovanie","unknown":"Neznámy"}
    summary="<p>Stav IPS: "+html.escape(labels.get(policy,"Neznámy"))+"</p>"
    if isinstance(approved,dict):
        summary+="<p>Blokovacie pravidlá: "+str(len(approved))+"</p>"
    actions=[]
    if state=="running" and not recovery:
        if deactivate_available is True:
            actions.append(("deactivate","Deaktivovať blokovanie pravidlami"))
        actions.append(("stop","Zastaviť IPS (môže prerušiť sieť)"))
    elif state in ("stopped","exited"):
        if recovery:
            actions.append(("acknowledge","Potvrdiť obnovu bez štartu"))
        elif status.get("activation_available") is True:
            actions.append(("start","Aktivovať IPS"))
    if not actions:
        return summary+"<p>Ovládanie IPS nedostupné: "+html.escape(str(status.get("readiness_reason","unknown")))+"</p>"
    result=[summary,"<p>Deaktivácia pravidiel nie je fyzický bypass.</p>"]
    for action,label in actions:
        result.append('<form method="post" action="./ips/action">'
                      '<input type="hidden" name="action" value="'+action+'">'
                      '<input type="hidden" name="csrf" value="'+html.escape(csrf,quote=True)+'">'
                      '<label><input type="checkbox" name="confirm" value="'+action+'" required> Potvrdzujem: '+html.escape(label)+'</label>'
                      '<button type="submit">'+html.escape(label)+'</button></form>')
    return "".join(result)
