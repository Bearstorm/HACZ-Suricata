"""Read-only local IPS history view. No integration credentials or writes."""
import html
import sqlite3
import runpy
from pathlib import Path
read=runpy.run_path(str(Path(__file__).with_name("ips-history-store.py")))["read"]

def render(path, *, verdict="all", ip=None, since=None, until=None, severity=None, signature_id=None):
    e=lambda v:html.escape(str(v),quote=True)
    try:
        rows=read(path,verdict,limit=100,ip=ip,since=since,until=until,severity=severity,signature_id=signature_id)
    except (OSError,sqlite3.Error,ValueError,TypeError):
        return "<p>IPS history unavailable / História IPS nedostupná</p>"
    labels={"blocked":"Zablokované / Blocked","detected":"Detekované / Detected","unknown":"Neznáme / Unknown"}
    if not rows:
        return "<p>Žiadne zodpovedajúce udalosti IPS</p>"
    headings=("Čas","Výsledok","Zdroj","Cieľ","Pravidlo","SID","Závažnosť")
    keys=("timestamp","verdict","source_ip","destination_ip","signature","signature_id","severity")
    def cell(row,k):
        if k=="signature":
            detail="".join("<p>"+e(label)+": "+e(row.get(key) or "—")+"</p>" for label,key in (("Protokol","protocol"),("Zdrojový port","source_port"),("Cieľový port","destination_port"),("Kategória","category"),("Akcia pravidla / Rule action","rule_action"),("Verdikt / Final action","final_action")))
            sid=str(row.get("signature_id",""))
            link=""
            if len(sid)<=10 and sid.isascii() and sid.isdigit() and 1<=int(sid)<=4294967295:
                link=f'<p><a href="./?rule_search={sid}#ips">Vyhľadať pravidlo</a></p>'
            return "<details><summary>"+e(row.get(k,""))+"</summary>"+detail+link+"</details>"
        return e(labels.get(row.get(k),"Neznáme") if k=="verdict" else row.get(k,""))
    return '<div style="overflow-x:auto"><table><thead><tr>'+''.join('<th>'+e(v)+'</th>' for v in headings)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+cell(row,k)+'</td>' for k in keys)+'</tr>' for row in rows)+'</tbody></table></div>'
