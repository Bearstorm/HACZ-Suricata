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

def render_catalog(rows, approved, csrf, query="", *, revision=""):
    """Add or remove one reviewed rule without dropping unrelated approvals."""
    e=lambda value:html.escape(str(value),quote=True)
    out=['<h3>Pravidlá / Rules</h3><form method="get" action="./#ips"><label>Vyhľadať pravidlo alebo SID<input name="rule_search" maxlength="128" value="'+e(query)+'"></label><button>Vyhľadať</button></form>']
    out.append('<p>Najviac 50 výsledkov. Zmeny vyžadujú potvrdenie.</p>')
    for row in rows:
        sid=row["sid"]
        current=approved.get(sid)==row["fingerprint"]
        desired=dict(approved)
        if current:
            desired.pop(sid,None)
        else:
            desired[sid]=row["fingerprint"]
        out.append('<details><summary>SID '+e(sid)+' — '+('Blokovanie' if current else 'Detekcia')+'</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+e(row["rule"])+'</pre>')
        if len(desired)<=128:
            out.append('<form method="post" action="./ips/approvals"><input type="hidden" name="csrf" value="'+e(csrf)+'"><input type="hidden" name="revision" value="'+e(revision)+'">')
            for key,fp in sorted(desired.items()):
                out.append('<input type="hidden" name="rule" value="'+e(str(key)+":"+fp)+'">')
            label="Vypnúť blokovanie pravidla" if current else "Povoliť blokovanie pravidla"
            out.append('<label><input type="checkbox" required name="confirm" value="apply"> Potvrdzujem: '+label+'</label><button>'+label+'</button></form>')
        out.append('</details>')
    return "".join(out)
