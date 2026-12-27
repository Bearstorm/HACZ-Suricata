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
    if status.get("storage_pressure") is True:
        summary+="<p>Úložisko: kritický stav – zmeny politiky sú obmedzené.</p>"
    if state=="running" and policy=="unknown":
        summary+="<p>Aktívna politika nepotvrdená. Skontrolujte IPS; núdzová deaktivácia zostáva dostupná.</p>"
    if recovery:
        summary+="<p>Vyžaduje sa kontrola obnovy IPS.</p>"
    actions=[]
    if state=="running":
        if deactivate_available is True:
            actions.append(("deactivate","Deaktivovať blokovanie pravidlami / Disable blocking"))
        actions.append(("stop","Zastaviť IPS (môže prerušiť sieť) / Stop IPS (may interrupt traffic)"))
    elif state in ("stopped","exited"):
        if recovery:
            actions.append(("acknowledge","Potvrdiť obnovu bez štartu / Acknowledge recovery without starting"))
        elif status.get("activation_available") is True:
            actions.append(("start","Aktivovať IPS / Start IPS"))
    if not actions:
        return summary+"<p>Ovládanie IPS nedostupné: "+html.escape(str(status.get("readiness_reason","unknown")))+"</p>"
    result=[summary,"<p>Deaktivácia pravidiel nie je fyzický bypass. / Rule deactivation is not physical bypass.</p>"]
    for action,label in actions:
        result.append('<form method="post" action="./ips/action">'
                      '<input type="hidden" name="action" value="'+action+'">'
                      '<input type="hidden" name="csrf" value="'+html.escape(csrf,quote=True)+'">'
                      '<label><input type="checkbox" name="confirm" value="'+action+'" required> Potvrdzujem: / I confirm '+html.escape(label)+'</label>'
                      '<button type="submit">'+html.escape(label)+'</button></form>')
    return "".join(result)

def render_catalog(rows, approved, csrf, query="", *, revision=""):
    """Review a bounded batch; retain approvals outside the visible search."""
    e=lambda value:html.escape(str(value),quote=True)
    out=['<h3>Pravidlá / Rules</h3><form method="get" action="./#ips"><label>Vyhľadať / Search pravidlo alebo SID / Search rule or SID<input name="rule_search" maxlength="128" value="'+e(query)+'"></label><button>Vyhľadať / Search</button></form>']
    out.append('<p>Najviac 50 výsledkov. Označ pravidlá, ktoré chceš zmeniť. Najprv sa zobrazí náhľad.</p>')
    out.append('<form method="post" action="./ips/preview"><input type="hidden" name="csrf" value="'+e(csrf)+'"><input type="hidden" name="revision" value="'+e(revision)+'">')
    for row in rows:
        sid=row["sid"]
        current=approved.get(sid)==row["fingerprint"]
        action="remove" if current else "add"
        value=action+":"+str(sid)+":"+row["fingerprint"]
        out.append('<details><summary>SID '+e(sid)+' — '+('Blokovanie' if current else 'Detekcia')+'</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">'+e(row["rule"])+'</pre></details>')
        out.append('<label><input type="checkbox" name="change" value="'+e(value)+'"> '+("Vypnúť blokovanie / Disable blocking" if current else "Povoliť blokovanie / Enable blocking")+" SID "+e(sid)+'</label>')
    if rows:
        out.append('<button>Skontrolovať vybrané zmeny / Review changes</button>')
    out.append('</form>')
    return "".join(out)

def render_preview(current, desired, csrf, revision, seal):
    """Render the exact complete policy and its delta; no action on preview."""
    e=lambda value:html.escape(str(value),quote=True)
    added=sorted(k for k in desired if current.get(k)!=desired[k])
    removed=sorted(k for k in current if desired.get(k)!=current[k])
    out=['<h3>Náhľad zmien IPS / Policy preview</h3>',
         '<p>Začnú blokovať: / Start blocking '+e(", ".join(map(str,added)) or "—")+'</p>',
         '<p>Prestanú blokovať: / Stop blocking '+e(", ".join(map(str,removed)) or "—")+'</p>',
         '<p>Celkový počet blokovacích pravidiel po zmene: '+str(len(desired))+'</p>',
         '<form method="post" action="./approvals">']
    for name,value in (("csrf",csrf),("revision",revision),("seal",seal)):
        out.append('<input type="hidden" name="'+name+'" value="'+e(value)+'">')
    for sid,fp in sorted(desired.items()):
        out.append('<input type="hidden" name="rule" value="'+e(str(sid)+":"+fp)+'">')
    out.append('<label><input type="checkbox" required name="confirm" value="apply"> Potvrdzujem uvedené zmeny / I confirm these changes</label><button>Použiť politiku / Apply policy</button></form><p><a href="../#ips">Zrušiť / Cancel</a></p>')
    return "".join(out)

def render_exception_drafts(rows):
    """Read-only draft table; never implies that exceptions are active."""
    e=lambda value:html.escape(str(value),quote=True)
    labels={"rule_ip":"IP + SID","bypass_ip":"Úplná výnimka IP z blokovania"}
    states={"unchanged":"Pravidlo nezmenené","changed":"Pravidlo zmenené – kontrola nutná",
            "missing":"Pravidlo chýba","requires_explicit_review":"Vyžaduje samostatné potvrdenie"}
    out=['<h3>Výnimky / Exceptions</h3>',
         '<p>Pripravené výnimky – nie sú aplikované do bežiacej Suricaty.</p>',
         '<p>Výnimka IP vypína blokovanie v oboch smeroch. Detekcia zostáva aktívna.</p>']
    if not rows:
        return "".join(out)+ '<p>Žiadne uložené výnimky.</p>'
    out.append('<table><thead><tr><th>Typ</th><th>IP</th><th>SID</th><th>Dôvod / Reason</th><th>Kontrola</th></tr></thead><tbody>')
    for row in rows:
        fields=(labels.get(row["kind"],"Neznámy"),row["ip"],
                row["sid"] if row["sid"] is not None else "—",row["reason"],
                states.get(row["state"],"Neznámy stav"))
        out.append("<tr>"+"".join("<td>"+e(value)+"</td>" for value in fields)+"</tr>")
    return "".join(out)+"</tbody></table>"

def render_exception_forms(rows, csrf):
    """Draft management only; applying a draft requires a separate workflow."""
    e=lambda value:html.escape(str(value),quote=True)
    out=['<section id="ips-exceptions"><h3>Správa pripravených výnimiek / Manage exception drafts</h3>',
         '<p>Uloženie ani odstránenie návrhu nemení aktívnu politiku IPS. / Saving or deleting a draft does not change active policy.</p>',
         '<form method="post" action="./ips/exception-drafts">',
         '<input type="hidden" name="csrf" value="'+e(csrf)+'">',
         '<input type="hidden" name="action" value="add">',
         '<label>Typ výnimky / Type <select name="kind"><option value="rule_ip">IP + SID</option><option value="bypass_ip">Úplná výnimka IP z blokovania / Full IP blocking exemption</option></select></label>',
         '<label>IP adresa / IP address <input name="ip" required maxlength="45"></label>',
         '<label>SID (pri bypasse ponechaj prázdne) / Leave SID empty for a host exemption <input name="sid" inputmode="numeric" maxlength="10"></label>',
         '<label>Dôvod / Reason <input name="reason" required maxlength="256"></label>',
         '<label><input type="checkbox" name="confirm" value="draft" required> Uložiť iba návrh, bez aktivácie / Save draft only</label>',
         '<button>Pridať návrh výnimky / Add draft</button></form>',
         '<p>Pre výnimku celého pravidla použite existujúcu správu blokovacích pravidiel.</p>']
    for row in rows:
        out.append('<form method="post" action="./ips/exception-drafts">')
        for name,value in (("csrf",csrf),("action","remove"),("kind",row["kind"]),("ip",row["ip"]),("sid",row["sid"] if row["sid"] is not None else ""),("reason","")):
            out.append('<input type="hidden" name="'+name+'" value="'+e(value)+'">')
        out.append('<label><input type="checkbox" required name="confirm" value="draft"> Odstrániť návrh / Remove draft '+e(row["ip"])+' / '+e(row["sid"] if row["sid"] is not None else "bypass")+'</label><button>Odstrániť návrh / Remove draft</button></form>')
    return "".join(out)+"</section>"

def render_saved_approvals(rows, active=None, csrf=None, revision=None):
    """Distinguish persisted reviews from currently enforced blocking rules."""
    e=lambda value:html.escape(str(value),quote=True)
    out=["<h3>Uložené schválenia pravidiel / Saved approvals</h3>",
         "<p>Uložené schválenie neznamená aktívne blokovanie. / Saved approval does not imply active blocking.</p>",
         "<p>Nezmenené: "+str(sum(r["state"]=="unchanged" for r in rows))+
         " / Vyžaduje kontrolu: "+str(sum(r["state"]!="unchanged" for r in rows))+"</p>"]
    for row in rows:
        out.append("<p>SID "+e(row["sid"])+" — "+("Nezmenené" if row["state"]=="unchanged" else "Vyžaduje kontrolu")+"</p>")
    if isinstance(active,dict) and csrf and revision:
        eligible=[row for row in rows if row["state"]=="unchanged" and row["sid"] not in active]
        if eligible:
            out.append('<form method="post" action="./ips/preview">')
            for name,value in (("csrf",csrf),("revision",revision)):
                out.append('<input type="hidden" name="'+name+'" value="'+e(value)+'">')
            out.append("<p>Vyber nezmenené schválenia na obnovenie cez existujúci náhľad politiky.</p>")
            for row in eligible[:50]:
                value="add:"+str(row["sid"])+":"+row["fingerprint"]
                out.append('<label><input type="checkbox" name="change" value="'+e(value)+'"> Obnoviť SID / Restore SID '+e(row["sid"])+'</label>')
            out.append("<button>Skontrolovať obnovenie schválení / Review restoration</button></form>")
    return "".join(out)

def host_list(rows):
    items="".join("<li>"+html.escape(r["ip"])+" — "+html.escape(r["reason"])+"</li>"
                  for r in rows if r["kind"]=="bypass_ip")
    return "<ul>"+items+"</ul>" if items else "<p>Žiadne / None</p>"

def scoped_list(rows):
    rows=[r for r in rows if r["kind"]=="rule_ip"]
    if not rows:
        return "<p>Žiadne výnimky IP + SID</p>"
    return "<ul>"+"".join(
        "<li>"+html.escape(row["ip"])+" / SID "+str(int(row["sid"]))+" — "+
        html.escape(row["reason"])+" <code>"+html.escape(row["fingerprint"])+"</code></li>"
        for row in rows)+"</ul>"

def render_scoped(status, csrf):
    active=status.get("active_exceptions")
    if active is None:
        return "<p>Aktívne výnimky IP + SID nie sú dostupné.</p>"
    out="<h3>Aktívne výnimky IP + SID / Active IP + SID exemptions</h3>"+scoped_list(active)
    out+="<h3>Aktívne úplné výnimky IP / Active host exemptions</h3>"+host_list(active)
    if (status.get("controls_enabled") is True and not status.get("recovery_required")
            and status["process"]["state"]=="running" and isinstance(status.get("approved_rules"),dict)):
        out+=('<form method="post" action="./ips/scoped-preview">'
              '<input type="hidden" name="csrf" value="'+html.escape(csrf)+'">'
              '<input type="hidden" name="revision" value="'+html.escape(status["policy_revision"])+'">'
              '<button>Skontrolovať zmeny výnimiek IP + SID / Review IP + SID changes</button></form>')
        if status["approved_rules"]:
            out+=('<form method="post" action="./ips/host-preview">'
                  '<input type="hidden" name="csrf" value="'+html.escape(csrf)+'">'
                  '<input type="hidden" name="revision" value="'+html.escape(status["policy_revision"])+'">'
                  '<button>Skontrolovať úplné výnimky IP / Review host exemptions</button></form>')
    return out

def render_host_preview(current, desired, csrf, revision, seal, approvals):
    out=('<h2>Úplná výnimka IP z blokovania / Full IP blocking exemption</h2>'
         '<strong>Vypne blokovanie pre všetky uvedené SID v oboch smeroch. Detekcia zostane aktívna. '
         'Disables blocking for all listed SIDs in both directions. Detection remains active.</strong>'
         '<p>Už blokované spojenie môže vyžadovať nové pripojenie. Previously blocked flows may need reconnection.</p>'
         '<h3>Teraz / Current</h3>'+host_list(current)+'<h3>Po potvrdení / Proposed</h3>'+host_list(desired)
         +'<p>SID '+", ".join(str(int(sid)) for sid in sorted(approvals))+'</p>')
    if host_list(current)!=host_list(desired):
        out+='<form method="post" action="./host-confirm">'
        for name,value in (("csrf",csrf),("revision",revision),("seal",seal)):
            out+='<input type="hidden" name="'+name+'" value="'+html.escape(value)+'">'
        out+='<label><input required type="checkbox" name="confirm" value="apply-host"> Nahradiť všetky úplné výnimky IP / Replace all host exemptions</label><button>Potvrdiť / Confirm</button></form>'
    return out+'<a href="../#ips-exceptions">Späť / Cancel</a>'

def render_scoped_preview(current, desired, csrf, revision, seal):
    out=('<h2>Náhľad výnimiek IP + SID</h2><p>Úplné výnimky IP sa nemenia. / Host exemptions stay unchanged.</p>'
         '<h3>Teraz / Current</h3>'+scoped_list(current)+'<h3>Po potvrdení / Proposed</h3>'+scoped_list(desired))
    if scoped_list(current)!=scoped_list(desired):
        label="Nahradiť všetky aktívne výnimky IP + SID / Replace all IP + SID exemptions" if any(r["kind"]=="rule_ip" for r in desired) else "Odstrániť všetky aktívne výnimky IP + SID / Remove all IP + SID exemptions"
        out+='<form method="post" action="./scoped-confirm">'
        for name,value in (("csrf",csrf),("revision",revision),("seal",seal)):
            out+='<input type="hidden" name="'+name+'" value="'+html.escape(value)+'">'
        out+='<label><input required type="checkbox" name="confirm" value="apply-scoped"> '+label+'</label><button>Potvrdiť zmenu / Confirm change</button></form>'
    else:
        out+="<p>Bez zmien</p>"
    return out+'<a href="../#ips-exceptions">Späť bez zmeny / Cancel</a>'
