import json
from pathlib import Path
source=Path(r'evidence/compose-onboarding-matrix/phase5-portable-gate3-20261125/clean-engine/sqli-benign-incidents.raw.json')
text=source.read_text(encoding='utf-8-sig').strip()
rows=json.loads(text) if text else []
summary=[]
for row in rows if isinstance(rows,list) else rows.values():
    ev=row.get('evidence',{})
    summary.append({k:ev.get(k) for k in ('event','request_id','route','categories','classification','source','decision_source','disposition','finding_id','model_version','score','threshold','input_profile')})
Path(r'evidence/compose-onboarding-matrix/phase5-portable-gate3-20261125/clean-engine/sqli-benign-incidents-redacted.json').write_text(json.dumps({'incident_count':len(summary),'incidents':summary},indent=2)+'\n',encoding='utf-8')
print(json.dumps({'incident_count':len(summary),'incidents':summary},indent=2))
