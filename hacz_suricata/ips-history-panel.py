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
    labels={"blocked":"Zablokované","detected":"Detekované","unknown":"Neznáme"}
    if not rows:
        return "<p>Žiadne zodpovedajúce udalosti IPS</p>"
    headings=("Čas","Výsledok","Zdroj","Cieľ","Pravidlo","SID","Závažnosť")
    keys=("timestamp","verdict","source_ip","destination_ip","signature","signature_id","severity")
    return '<div style="overflow-x:auto"><table><thead><tr>'+''.join('<th>'+e(v)+'</th>' for v in headings)+'</tr></thead><tbody>'+''.join('<tr>'+''.join('<td>'+e(labels.get(row.get(k),"Neznáme") if k=="verdict" else row.get(k,""))+'</td>' for k in keys)+'</tr>' for row in rows)+'</tbody></table></div>'
