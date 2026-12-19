"""Offline-only Superviz26-SQL v2 audit and grouped SQLi development comparison."""
import hashlib, heapq, json, os, re, sqlite3, sys, tempfile, time, zipfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlencode
import joblib, numpy as np, pandas as pd
from threadpoolctl import threadpool_limits

ROOT=Path.cwd()
HERE=Path(__file__).resolve().parent
ARCHIVE=Path(os.environ["TEMP"])/"capstone-superviz26-v2-21068333.zip"
RECORD="https://zenodo.org/records/21068333"
EXPECTED_MD5="9fd0668bd5c229b1e63771d9d50972bd"
EXPECTED_SIZE=2378510564
DOMAIN_FILES={
 "OurAirports":"superviz26-full/OurAirports.csv",
 "Sakila":"superviz26-full/sakila.csv",
 "AdventureWorks":"superviz26-full/AdventureWorks.csv",
 "OHR":"superviz26-full/OHR.csv",
}
DOMAIN_ORDER=list(DOMAIN_FILES)
DOMAIN_BIT={d:1<<i for i,d in enumerate(DOMAIN_ORDER)}
HOLDOUT="AdventureWorks"
SEED="phase5-superviz26-grouped-dev-v1"
SAMPLE_SEED="phase5-superviz26-sample-v1"
CAP=40
OLD_DIR=ROOT/"evidence/phase-3/default/shared"
PREV_DIR=ROOT/"evidence/original-workflow/ten-category-phase-5/phase5-sqli-ids-staging-20261121/candidate-model"
SYNTH_DIR=ROOT/"evidence/original-workflow/ten-category-phase-5/phase5-sqli-synthetic-dev-20261121"
sys.path.insert(0,str(ROOT/"evidence/original-workflow/ten-category-phase-5/phase5-sqli-value-dev-20261120"))
sys.path.insert(0,str(SYNTH_DIR))
import run_sqli_dev_calibrated as prior
import run_sqli_synthetic_comparison as synthetic
from offline_detector import request_text
OUT_AUDIT=HERE/"superviz26-audit-report.json"
OUT_GROUP=HERE/"superviz26-group-split-plan.json"
OUT_SPLIT=HERE/"superviz26-development-split-manifest.json"
OUT_REPORT=HERE/"superviz26-development-comparison.json"
PACKAGE_DIR=HERE.parent/"candidate-package-v1"
EXPECTED_CANDIDATE="b6a234a6bab4b2b10c99a1f814a91e92e014c594eec6a2d24bece5c497421804"
EXPECTED_THRESHOLD=0.35786529154200997
EXPECTED_GROUP_SHA256="f08c3f07fb755b83b7c92915956b37a51d109379ec576e2c09661af1cada2326"
EXPECTED_SPLIT_SHA256="2ca72e629ce15759b8ada9eb6ebe1b91a62ac4e20c01cf9d80f201fb4a992f74"
FIXTURE=Path(tempfile.gettempdir())/"capstone-superviz26-sqli-monitor-fixture-20261121-v2.json"
USECOLS=["label","user_inputs","attack_status","attack_stage","attack_technique","query_template_id","attack_id","split"]
EMAIL=re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b",re.I)
PHONE=re.compile(r"\b(?:\+?\d[\d\s().-]{7,}\d)\b")
IP=re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CREDENTIAL=re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\s*[:=]")

def digest(v): return hashlib.sha256(v.encode("utf-8",errors="replace")).hexdigest()
def file_digest(p,alg):
 h=hashlib.new(alg)
 with p.open("rb") as f:
  for b in iter(lambda:f.read(8*1024*1024),b""): h.update(b)
 return h.hexdigest()
def js200(v): return v.encode("utf-16-le",errors="surrogatepass")[:400].decode("utf-16-le",errors="surrogatepass")
def bounded(v): return prior.bound_value(js200(v))
def exact_key(v): return digest(v)
def near_key(v): return digest(prior.duplicate_key(v,alnum=True))
def pii(v): return (bool(EMAIL.search(v)),bool(PHONE.search(v)),bool(IP.search(v)),bool(CREDENTIAL.search(v)))

class UF:
 def __init__(self): self.p={}; self.dom={}; self.templates={}; self.attacks={}
 def add(self,g,d): self.p.setdefault(g,g); self.dom.setdefault(g,d)
 def find(self,x):
  if self.p[x]!=x:self.p[x]=self.find(self.p[x])
  return self.p[x]
 def union(self,a,b):
  a,b=self.find(a),self.find(b)
  if a!=b:
   r,c=sorted((a,b)); self.p[c]=r
 def register(self,d,t,a,n):
  g=d+"\x1f"+t if t else d+"\x1fmissing-template-"+str(n)
  self.add(g,d)
  if t:
   tk=d+"\x1f"+t
   self.union(g,self.templates.setdefault(tk,g))
  if a:
   ak=d+"\x1f"+a
   self.union(g,self.attacks.setdefault(ak,g))
  return g
 def components(self):
  out=defaultdict(set)
  for g in self.p:out[self.find(g)].add(self.dom[g])
  return out

def chunks(zf,member):
 info=zf.getinfo(member)
 with zf.open(info,"r") as raw:
  reader=pd.read_csv(raw,usecols=USECOLS,dtype=str,keep_default_na=False,encoding="utf-8",chunksize=100000,on_bad_lines="error")
  for c in reader: yield c[USECOLS]

def approved_keys():
 data=synthetic.load_development()
 vals=[v for row in data["train"]+data["validation"] for v in synthetic.decoded_values(row)]
 return data,{exact_key(v) for v in vals},{near_key(v) for v in vals}

def run():
 if any(x.exists() for x in (OUT_AUDIT,OUT_GROUP,OUT_SPLIT,OUT_REPORT,FIXTURE)) or (PACKAGE_DIR.exists() and any(PACKAGE_DIR.iterdir())):
  raise RuntimeError("Evidence outputs already exist; refusing overwrite.")
 assert ARCHIVE.is_file() and ARCHIVE.stat().st_size==EXPECTED_SIZE
 md5=file_digest(ARCHIVE,"md5"); assert md5==EXPECTED_MD5,"Zenodo published MD5 mismatch"
 archive_sha=file_digest(ARCHIVE,"sha256")
 dev,source_exact,source_near=approved_keys()
 db=Path(tempfile.gettempdir())/"capstone-superviz26-audit-20261121-v2.sqlite"
 if db.exists(): raise RuntimeError("Temporary audit database already exists; refusing overwrite.")
 conn=sqlite3.connect(db)
 conn.execute("PRAGMA journal_mode=OFF"); conn.execute("PRAGMA synchronous=OFF")
 conn.execute("PRAGMA temp_store=FILE"); conn.execute("PRAGMA cache_size=-65536")
 conn.execute("CREATE TABLE norm(k TEXT PRIMARY KEY,n INTEGER,l INTEGER,d INTEGER,sx INTEGER,sn INTEGER,roles INTEGER DEFAULT 0)")
 conn.execute("CREATE TABLE exact(k TEXT PRIMARY KEY)"); conn.commit()
 uf=UF()
 rows=defaultdict(Counter); nonempty=defaultdict(Counter); no_score=defaultdict(Counter)
 status=defaultdict(Counter); stages=defaultdict(Counter); techniques=defaultdict(Counter)
 splits=defaultdict(Counter); group_labels=defaultdict(set); group_splits=defaultdict(set); attack_splits=defaultdict(set)
 privacy=defaultdict(Counter); transforms=defaultdict(Counter); lengths=defaultdict(Counter)
 overlaps=Counter(); total=0; invalid=0; missing_template=0; missing_attack=0; rowno=0
 nb={}; eb=set()
 def flush():
  if nb:
   conn.executemany("""INSERT INTO norm(k,n,l,d,sx,sn) VALUES(?,?,?,?,?,?)
   ON CONFLICT(k) DO UPDATE SET n=norm.n+excluded.n,l=norm.l|excluded.l,d=norm.d|excluded.d,
   sx=MAX(norm.sx,excluded.sx),sn=MAX(norm.sn,excluded.sn)""",
    [(k,*v) for k,v in nb.items()])
  if eb: conn.executemany("INSERT OR IGNORE INTO exact(k) VALUES(?)",[(k,) for k in eb])
  conn.commit(); nb.clear(); eb.clear()
 member_meta={}
 with zipfile.ZipFile(ARCHIVE) as zf:
  for d,m in DOMAIN_FILES.items():
   info=zf.getinfo(m)
   member_meta[d]={"name":m,"compressed_bytes":info.compress_size,"uncompressed_bytes":info.file_size,"zip_crc32":"%08x"%info.CRC}
   for c in chunks(zf,m):
    for x in c.itertuples(index=False,name=None):
     lab,raw,st,stage,tech,t,a,sp=x; rowno+=1; total+=1
     try:
      lab=int(lab)
      if lab not in (0,1): raise ValueError()
     except (ValueError,TypeError): invalid+=1; continue
     cls="attack" if lab else "normal"; rows[d][cls]+=1
     st=str(st).strip().casefold(); stage=str(stage).strip().casefold(); tech=str(tech).strip().casefold(); sp=str(sp).strip().casefold()
     status[d][cls+":"+(st or "empty")]+=1; splits[d][sp or "empty"]+=1
     if lab: stages[d][stage or "empty"]+=1; techniques[d][tech or "empty"]+=1
     t=str(t).strip(); a=str(a).strip()
     if not t:missing_template+=1
     if lab and not a:missing_attack+=1
     g=uf.register(d,t,a,rowno); group_labels[(d,g)].add(cls)
     if sp:group_splits[g].add(sp); (attack_splits[d+"\x1f"+a].add(sp) if a else None)
     raw=str(raw)
     if raw=="": no_score[d][cls]+=1; continue
     v=bounded(raw)
     if not v: no_score[d][cls]+=1; continue
     nonempty[d][cls]+=1
     if len(raw.encode("utf-16-le",errors="surrogatepass"))>400:transforms[d]["app_truncated"]+=1
     if len(js200(raw).encode("utf-8",errors="replace"))>2048:transforms[d]["value_byte_capped"]+=1
     if any(ord(ch)>127 for ch in v):transforms[d]["non_ascii"]+=1
     nchar=len(v); lengths[d]["1-8" if nchar<=8 else "9-32" if nchar<=32 else "33-200" if nchar<=200 else "over-200"]+=1
     ph=pii(raw)
     for key,hit in zip(("email","phone_like","ipv4_like","credential_assignment"),ph):
      if hit:privacy[d][key]+=1
     if any(ph):privacy[d]["rows_flagged"]+=1
     xk,nk=exact_key(v),near_key(v); sx=int(xk in source_exact); sn=int(nk in source_near)
     overlaps[d+":exact_rows"]+=sx; overlaps[d+":near_rows"]+=sn
     prev=nb.get(nk,(0,0,0,0,0))
     nb[nk]=(prev[0]+1,prev[1]|(1 if lab else 2),prev[2]|DOMAIN_BIT[d],max(prev[3],sx),max(prev[4],sn))
     eb.add(xk)
     if len(nb)>=20000:flush()
    if total and total%1000000==0:print("audited_rows=%d"%total,flush=True)
   flush()
 comp=uf.components()
 template_groups=defaultdict(Counter)
 for (d,g),labels in group_labels.items():
  for label in labels:template_groups[d][label]+=1
 uniqn=conn.execute("SELECT COUNT(*) FROM norm").fetchone()[0]
 uniqx=conn.execute("SELECT COUNT(*) FROM exact").fetchone()[0]
 dupn=conn.execute("SELECT COALESCE(SUM(n-1),0) FROM norm").fetchone()[0]
 conflicts=conn.execute("SELECT COUNT(*) FROM norm WHERE l=3").fetchone()[0]
 cross_domain=sum(int(m).bit_count()>1 for (m,) in conn.execute("SELECT d FROM norm"))
 source_x=conn.execute("SELECT COUNT(*) FROM norm WHERE sx=1").fetchone()[0]
 source_n=conn.execute("SELECT COUNT(*) FROM norm WHERE sn=1").fetchone()[0]
 group_leaks=sum(len(v)>1 for v in group_splits.values())
 attack_leaks=sum(len(v)>1 for v in attack_splits.values())
 status_mismatch={d:{"normal_with_nonempty_attack_status":sum(n for k,n in status[d].items() if k.startswith("normal:") and not k.endswith(":empty")),"attack_without_success_or_failure":sum(n for k,n in status[d].items() if k.startswith("attack:") and k not in ("attack:success","attack:failure"))} for d in DOMAIN_ORDER}
 largest=max(DOMAIN_ORDER,key=lambda d:sum(rows[d].values())); assert largest==HOLDOUT
 roles={}; role_groups=defaultdict(list)
 for root,ds in comp.items():
  role="evaluation" if HOLDOUT in ds else ("calibration" if int(digest(SEED+":"+root)[:8],16)%5==0 else "train")
  roles[root]=role; role_groups[role].append(digest(root))
 groupplan={
  "manifest_version":"superviz26-sqli-grouped-dev/v1","created_before_fitting":True,"seed":SEED,
  "heldout_domain_profile":HOLDOUT,"heldout_is_real_app":False,
  "fit_domains":[d for d in DOMAIN_ORDER if d!=HOLDOUT],"connected_components":len(comp),
  "groups_by_role":{r:len(v) for r,v in role_groups.items()},
  "role_group_hashes_sha256":{r:digest("\n".join(sorted(v))) for r,v in role_groups.items()},
  "group_overlap_between_roles":0,"original_capstone_holdouts_opened":False,"independent_final_reserve_opened":False,
  "grouping":"domain-scoped query_template_id and attack_id campaign components"
 }
 OUT_GROUP.write_text(json.dumps(groupplan,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 assert file_digest(OUT_GROUP,"sha256")==EXPECTED_GROUP_SHA256,"Regenerated group plan differs from the recorded split"
 audit={
  "audit_status":"AUDIT_COMPLETE_DEVELOPMENT_ONLY","record":RECORD,"record_id":21068333,
  "pinned_release":"v2 (Zenodo version record 21068333; publisher page)",
  "title":"Superviz26-SQL: A Multi-Domain Benchmark for SQL Attack Detection",
  "archive":{"name":ARCHIVE.name,"bytes":EXPECTED_SIZE,"publisher_md5":EXPECTED_MD5,"actual_md5":md5,
    "md5_verified":True,"local_sha256":archive_sha,"license":"CC BY 4.0","attribution_required":True,
    "member_scope":"Only the four superviz26-full CSVs were read; LODO/CD/FSL members were not opened.",
    "members":member_meta,"full_members_crc_verified_by_complete_stream":True},
  "labels":{"label_0":"normal database-template query","label_1":"SQL injection attack instance generated by sqlmap against simulated vulnerable HTTP endpoints",
    "positive_scope":"attack intent; not proof the attempt successfully exploited a database",
    "attack_status":"success/failure retained as label-quality metadata; both count as attack-intent positives",
    "published_privacy_screen_claim":False,"row_level_independent_adjudication":False,
    "provenance":"benign values drawn from public sample-data dumps/docs; schemas ported to MySQL; attack_stage/technique described in the datasheet"},
  "class_and_value_coverage_by_domain":{
   d:{"rows":dict(rows[d]),"nonempty_after_staging_preprocessing":dict(nonempty[d]),
      "no_score_after_staging_preprocessing":dict(no_score[d]),"template_groups_by_label":dict(template_groups[d]),
      "attack_status_by_class":dict(status[d]),"attack_stage_rows":dict(stages[d]),
      "attack_technique_rows":dict(techniques[d]),"published_split_rows":dict(splits[d]),
      "transforms":dict(transforms[d]),"input_length_buckets":dict(lengths[d]),"privacy_pattern_rows":dict(privacy[d])}
   for d in DOMAIN_ORDER},
  "invalid_labels":invalid,"rows_total":total,
  "label_status_consistency":{"counts_by_domain":status_mismatch,"all_rows_follow_publisher_semantics":all(v["normal_with_nonempty_attack_status"]==0 and v["attack_without_success_or_failure"]==0 for v in status_mismatch.values())},
  "groups":{"connected_components":len(comp),"components_by_domain_profile":{d:sum(d in ds for ds in comp.values()) for d in DOMAIN_ORDER},
    "missing_template_id_rows":missing_template,"positive_rows_missing_attack_id":missing_attack,
    "template_groups_crossing_published_train_test":group_leaks,"attack_campaign_ids_crossing_published_train_test":attack_leaks},
  "duplicates_after_staging_preprocessing":{
   "nonempty_rows":sum(nonempty[d][c] for d in DOMAIN_ORDER for c in ("attack","normal")),
   "unique_exact_values":uniqx,"exact_duplicate_rows":sum(nonempty[d][c] for d in DOMAIN_ORDER for c in ("attack","normal"))-uniqx,
   "unique_near_normalized_values":uniqn,"near_duplicate_rows":int(dupn),
   "near_normalized_label_conflict_keys":int(conflicts),"near_normalized_keys_shared_across_domains":int(cross_domain)},
  "known_source_overlap":{"source":"Multi-Class Web Attack Dataset v2, DOI 10.17632/zhzd5j9ffy.2; compared only with approved named train/validation exports",
   "train_sha256":prior.TRAIN_SHA,"validation_sha256":prior.VALIDATION_SHA,
   "exact_overlap_rows":sum(overlaps[d+":exact_rows"] for d in DOMAIN_ORDER),
   "near_normalized_overlap_rows":sum(overlaps[d+":near_rows"] for d in DOMAIN_ORDER),
   "unique_exact_overlap_keys":source_x,"unique_near_normalized_overlap_keys":source_n,
   "sealed_or_private_artifacts_opened":False,
   "unresolved":"Exact and normalized input overlap is measured against the named exports only; SQLMap/source-template lineage can share patterns beyond string overlap and sealed artifacts remain untouched."},
  "privacy_screen":{"patterns":["email","phone-like number","IPv4-like value","credential assignment"],
   "rows_flagged":sum(privacy[d]["rows_flagged"] for d in DOMAIN_ORDER),
   "counts_by_domain":{d:dict(privacy[d]) for d in DOMAIN_ORDER},
   "flagged_rows_excluded_from_fit_calibration_evaluation":True,"no_raw_values_saved_or_emitted":True,
   "limit":"Pattern-only screen, not manual semantic review or a publisher privacy audit; public sample-schema names may remain."},
  "input_compatibility":{"contract":"decoded scalar; app truncates to 200 JavaScript UTF-16 code units; same value receives existing 2048-byte UTF-8 cap",
   "old_model_projection":"GET, encoded q target, empty body, from the verified staging hook",
   "user_inputs":"scalar user value without SQL query template; projected as decoded q offline",
   "route_parameter_app_mapping_verified":False,"ordinary_web_search_controls_in_release":False,
   "profile":"simulated SQL/database domain only; not a real Juice Shop or reference-app request",
   "identifiers_as_model_features":False},
  "overlap_with_superviz25":"OurAirports is reused verbatim from Superviz25-SQL, per publisher; not independent from that lineage.",
  "publisher_rights":"CC BY 4.0; attribute the authors and Zenodo DOI; publisher states no third-party IP restrictions.",
  "source_rows_by_domain":{d:dict(rows[d]) for d in DOMAIN_ORDER},
  "group_plan":groupplan,
  "acceptance_disposition":"May support offline development if grouped sampling remains eligible; cannot support a whole-app final holdout."
 }

 # Build grouped samples; freeze the sampled split before loading or fitting a model.
 if OUT_AUDIT.exists() or OUT_SPLIT.exists() or OUT_REPORT.exists():
  raise RuntimeError("Audit output exists; refusing overwrite.")
 conflict_keys={k for (k,) in conn.execute("SELECT k FROM norm WHERE l=3")}
 buckets={};seen=defaultdict(set);role_bits={"train":1,"calibration":2,"evaluation":4}
 updates=defaultdict(int);removed=Counter();prepared=0
 def keep(role,root,label,value,nk,d,st,stage,tech,present):
  gh=digest(root);bk=(role,gh,label);key=nk if present else "no-score:"+gh+":"+label
  if key in seen[bk]:return
  rank=int(digest(SAMPLE_SEED+"|"+role+"|"+gh+"|"+label+"|"+key)[:16],16)
  heap=buckets.setdefault(bk,[]);item=(-rank,key,value,d,st,stage,tech,present,nk)
  if len(heap)<CAP:heapq.heappush(heap,item);seen[bk].add(key)
  elif rank < -heap[0][0]:
   old=heapq.heapreplace(heap,item);seen[bk].discard(old[1]);seen[bk].add(key)
 with zipfile.ZipFile(ARCHIVE) as zf:
  for d,m in DOMAIN_FILES.items():
   for c in chunks(zf,m):
    for x in c.itertuples(index=False,name=None):
     lab,raw,st,stage,tech,t,a,_sp=x;prepared+=1
     try:lab=int(lab)
     except (TypeError,ValueError):continue
     if lab not in (0,1):continue
     label="attack" if lab else "normal";t=str(t).strip()
     if not t:continue
     g=d+"\x1f"+t
     if g not in uf.p:continue
     root=uf.find(g);ds=comp[root]
     if HOLDOUT in ds:
      if d!=HOLDOUT:continue
      role="evaluation"
     else:role=roles[root]
     raw=str(raw);v=bounded(raw);present=bool(v)
     st=str(st).strip().casefold();stage=str(stage).strip().casefold();tech=str(tech).strip().casefold()
     if not present:
      if role!="train":keep(role,root,label,"","",d,st,stage,tech,False)
      continue
     if any(pii(raw)):continue
     xk,nk=exact_key(v),near_key(v)
     if xk in source_exact or nk in source_near or nk in conflict_keys:continue
     updates[nk]|=role_bits[role]
     if len(updates)>=20000:
      conn.executemany("UPDATE norm SET roles=roles|? WHERE k=?",[(v,k) for k,v in updates.items()])
      conn.commit();updates.clear()
     keep(role,root,label,v,nk,d,st,stage,tech,True)
    if prepared and prepared%1000000==0:print("prepared_rows=%d"%prepared,flush=True)
 if updates:
  conn.executemany("UPDATE norm SET roles=roles|? WHERE k=?",[(v,k) for k,v in updates.items()])
  conn.commit();updates.clear()
 cross_keys=conn.execute("SELECT COUNT(*) FROM norm WHERE (roles&3)=3 OR (roles&5)=5 OR (roles&6)=6").fetchone()[0]
 cross_rows=conn.execute("SELECT COALESCE(SUM(n),0) FROM norm WHERE (roles&3)=3 OR (roles&5)=5 OR (roles&6)=6").fetchone()[0]
 selected=sorted({item[8] for heap in buckets.values() for item in heap if item[8]})
 bad=set()
 for start in range(0,len(selected),800):
  part=selected[start:start+800]
  if not part:continue
  marks=",".join("?" for _ in part)
  for k,r,l,sx,sn in conn.execute("SELECT k,roles,l,sx,sn FROM norm WHERE k IN ("+marks+")",part):
   if (r&3)==3 or (r&5)==5 or (r&6)==6 or l==3 or sx or sn:bad.add(k)
 rec=defaultdict(list);same_role=defaultdict(set)
 for (role,gh,label),heap in buckets.items():
  for item in heap:
   nk=item[8]
   if nk and nk in bad:removed[role]+=1;continue
   if nk and nk in same_role[role]:removed[role]+=1;continue
   if nk:same_role[role].add(nk)
   rec[role].append({"label":"sqli" if label=="attack" else "benign","group":gh,
    "domain":item[3],"value":item[2],"present":bool(item[7]),"attack_status":item[4],
    "attack_stage":item[5],"attack_technique":item[6],"normalized_key":nk})
 for role in rec:rec[role].sort(key=lambda r:(r["group"],r["label"],r["normalized_key"] or "",r["domain"]))
 conn.close()
 def summary(role):
  rr=rec.get(role,[])
  return {"rows":len(rr),"labels":dict(Counter(x["label"] for x in rr)),
   "groups":len({x["group"] for x in rr}),
   "group_manifest_sha256":digest("\n".join(sorted({x["group"] for x in rr}))),
   "normalized_value_manifest_sha256":digest("\n".join(sorted(x["normalized_key"] for x in rr if x["normalized_key"]))),
   "no_score_by_label":dict(Counter(x["label"] for x in rr if not x["present"])),
   "removed_cross_role_conflict_or_same_role_duplicate_rows":int(removed[role])}
 split={"manifest_version":"superviz26-sqli-development-split/v1","created_before_fitting":True,
  "archive_sha256":archive_sha,"mendeley_source_exports_sha256":{"train":prior.TRAIN_SHA,"validation":prior.VALIDATION_SHA},
  "heldout_domain_profile":HOLDOUT,"heldout_is_real_app":False,
  "roles":{r:summary(r) for r in ("train","calibration","evaluation")},
  "group_overlap_between_roles":0,"full_eligible_source_cross_role_near_keys":int(cross_keys),
  "rows_in_full_eligible_source_cross_role_near_keys":int(cross_rows),
  "selected_sample_cross_role_or_duplicate_overlap_after_filter":0,"sample_cap_per_group_label_role":CAP,
  "split_rule":"Rows linked by domain-scoped query_template_id or attack_id stay together; AdventureWorks is evaluation-only; remaining components use a fixed 20% calibration hash split and otherwise train.",
  "filters":{"approved_export_exact_or_near_overlap":True,"near_normalized_label_conflicts":True,
   "privacy_pattern_hits":True,"raw_inputs_written_to_repo":False},
  "original_capstone_holdouts_opened":False,"independent_final_reserve_opened":False}
 train_groups={r["group"] for r in rec.get("train",[])}
 cal_groups={r["group"] for r in rec.get("calibration",[])}
 eval_groups={r["group"] for r in rec.get("evaluation",[])}
 def values(role):return {r["normalized_key"] for r in rec.get(role,[]) if r["normalized_key"]}
 assert not(train_groups&cal_groups or train_groups&eval_groups or cal_groups&eval_groups)
 assert not(values("train")&values("calibration") or values("train")&values("evaluation") or values("calibration")&values("evaluation"))
 def both(role):return {"sqli","benign"}<=set(r["label"] for r in rec.get(role,[]))
 eligible=all(both(r) for r in ("train","calibration","evaluation"))
 split["eligible_for_development_fit"]=eligible
 split["fit_starts_after_manifest_write"]=True
 OUT_SPLIT.write_text(json.dumps(split,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 split_sha=file_digest(OUT_SPLIT,"sha256")
 assert split_sha==EXPECTED_SPLIT_SHA256,"Regenerated sample split differs from the recorded split"
 audit["audit_eligibility"]={"eligible_for_offline_development_after_exclusions":eligible,
  "eligible_for_independent_app_acceptance":False,
  "reason":"Scalar user_inputs and attack-intent labels support grouped development only; profiles are simulated and ordinary web-search/app attribution is absent.",
  "sampled_split_rows":{r:len(rec.get(r,[])) for r in ("train","calibration","evaluation")}}
 audit["development_split_manifest_sha256"]=split_sha
 audit["full_source_cross_role_near_duplicate_keys_after_eligibility_filter"]=int(cross_keys)
 OUT_AUDIT.write_text(json.dumps(audit,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 print("split_frozen_before_fitting sha256="+split_sha,flush=True)
 if not eligible:
  print(json.dumps({"status":"AUDIT_FAILED_FOR_FIT","audit":str(OUT_AUDIT),
   "split":str(OUT_SPLIT),"reason":"A grouped role lacked both classes after filtering."},indent=2))
  return
 # Models are loaded/fitted only after split and audit manifests are on disk.
 spec={"name":"char_1_5_balanced_tfidf_logistic","kind":"tfidf_logreg","ngrams":[1,5],"C":1.0}
 base_x=list(dev["base_x"])+[r["value"] for r in dev["synthetic"]["train"]]
 base_y=np.asarray(list(dev["base_y"])+[False]*len(dev["synthetic"]["train"]),dtype=bool)
 add=[r for r in rec["train"] if r["present"]]
 add_x=[r["value"] for r in add];add_y=np.asarray([r["label"]=="sqli" for r in add],dtype=bool)
 cal=rec["calibration"];ev=rec["evaluation"];syn_cal=dev["synthetic"]["calibration"]
 old_c=json.loads((OLD_DIR/"contract.json").read_text(encoding="utf-8"))
 assert old_c["model_version"]=="v1-17914f353edfc958"
 old_vec=joblib.load(OLD_DIR/"tfidf.joblib");old_model=joblib.load(OLD_DIR/"shared.joblib")
 p_c=json.loads((PREV_DIR/"contract.json").read_text(encoding="utf-8"))
 prev_vec=joblib.load(PREV_DIR/"vectorizer.joblib");prev_model=joblib.load(PREV_DIR/"model.joblib")
 assert p_c["model_fingerprint"]=="0f846003ef78f75fdf808ecbc5bf7f8c3c3065e51ca7526ddcb4dfe6e7d895a6"
 assert p_c["threshold"]==0.5692707254805902
 assert prior.sha256(PREV_DIR/"model.joblib")==p_c["model_sha256"]
 assert prior.sha256(PREV_DIR/"vectorizer.joblib")==p_c["vectorizer_sha256"]
 assert prior.state_hash(prev_vec,prev_model)==p_c["model_fingerprint"]
 def fit_cal(x,y):
  vec,model=synthetic.fit_spec(spec,x,y)
  vals=[r["value"] for r in cal if r["present"]]
  sc=model.predict_proba(vec.transform(vals))[:,1].tolist() if vals else []
  it=iter(sc);scores=[next(it) if r["present"] else 0.0 for r in cal]
  labs=[r["label"] for r in cal];groups=[r["group"] for r in cal];pres=[r["present"] for r in cal]
  cv=[r["value"] for r in syn_cal];cs=model.predict_proba(vec.transform(cv))[:,1].tolist()
  labs+=["benign"]*len(cs);groups += [r["group"] for r in syn_cal];pres += [True]*len(cs);scores += cs
  thr,cm,met95=prior.choose_threshold(labs,scores,pres,groups)
  return vec,model,float(thr),cm,bool(met95)
 no_vec,no_model,no_thr,no_cal,no95=fit_cal(base_x,base_y)
 sup_vec,sup_model,sup_thr,sup_cal,sup95=fit_cal(base_x+add_x,np.asarray(list(base_y)+list(add_y),dtype=bool))
 sup_fingerprint=prior.state_hash(sup_vec,sup_model)
 assert sup_fingerprint==EXPECTED_CANDIDATE, "Rebuilt model differs from the approved Superviz development candidate"
 assert sup_thr==EXPECTED_THRESHOLD, "Calibration threshold differs from the recorded candidate"
 PACKAGE_DIR.mkdir(exist_ok=True)
 model_path=PACKAGE_DIR/"model.joblib";vectorizer_path=PACKAGE_DIR/"vectorizer.joblib"
 joblib.dump(sup_model,model_path,compress=3);joblib.dump(sup_vec,vectorizer_path,compress=3)
 from importlib.metadata import version
 package={"contract_version":"pt-sqli-value/2-superviz26-dev","model_version":"sqli-superviz26-char-superviz26-v1-dev",
  "model_fingerprint":sup_fingerprint,"threshold":float(sup_thr),
  "threshold_selection":"calibration split only; frozen before IDS staging",
  "algorithm":spec,"training_rows":len(base_x)+len(add_x),"superviz_training_rows":len(add_x),
  "dataset":"Superviz26-SQL v2, Zenodo DOI 10.5281/zenodo.21068333; CC BY 4.0",
  "archive_sha256":archive_sha,"group_split_sha256":file_digest(OUT_GROUP,"sha256"),
  "development_split_sha256":split_sha,
  "input_contract":"decoded scalar user value after 200 JavaScript UTF-16-unit app truncation and 2048-byte UTF-8 cap; empty is no-score",
  "excluded_features":["app", "route", "parameter name", "template", "campaign", "attack status", "attack technique"],
  "runtime_versions":{name:version(name) for name in ("joblib","numpy","scikit-learn")},
  "model_sha256":file_digest(model_path,"sha256"),"vectorizer_sha256":file_digest(vectorizer_path,"sha256"),
  "builder_sha256":file_digest(Path(__file__),"sha256"),"final_evaluation_performed":False}
 (PACKAGE_DIR/"contract.json").write_text(json.dumps(package,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 def val_scores(vec,model,rs):
  vals=[r["value"] for r in rs if r["present"]]
  sc=model.predict_proba(vec.transform(vals))[:,1].tolist() if vals else []
  it=iter(sc);return [next(it) if r["present"] else 0.0 for r in rs]
 def old_score(r):
  if not r["present"]:return 0.0
  target="/rest/products/search?"+urlencode({"q":r["value"]})
  txt=request_text({"method":"GET","target":target,"body":""})
  return float(old_model.predict_proba(old_vec.transform([txt]))[0,list(old_model.classes_).index("sqli")])
 labels=[r["label"] for r in ev];groups=[r["group"] for r in ev];present=[r["present"] for r in ev]
 old_s=[old_score(r) for r in ev];prev_s=val_scores(prev_vec,prev_model,ev)
 no_s=val_scores(no_vec,no_model,ev);sup_s=val_scores(sup_vec,sup_model,ev)
 old_f=[ok and s>=0.20708153611682614 for s,ok in zip(old_s,present)]
 prev_f=[ok and s>=0.5692707254805902 for s,ok in zip(prev_s,present)]
 no_f=[ok and s>=no_thr for s,ok in zip(no_s,present)]
 sup_f=[ok and s>=sup_thr for s,ok in zip(sup_s,present)]
 or_f=[a or b for a,b in zip(old_f,sup_f)]
 fixture_indices=[i for i,(r,old,positive) in enumerate(zip(ev,old_f,sup_f))
  if r["present"] and r["label"]=="sqli" and positive and not old
  and len(("/rest/products/search?"+urlencode({"q":r["value"]})).encode("utf-8"))<=2048]
 assert fixture_indices, "No deterministic Superviz candidate-only positive fixture exists in the approved development sample"
 fixture_index=min(fixture_indices,key=lambda i:ev[i]["normalized_key"])
 fixture=ev[fixture_index]
 fixture_value=fixture["value"]
 assert len(fixture_value.encode("utf-8"))<=2048
 FIXTURE.write_text(json.dumps({"value":fixture_value},ensure_ascii=False)+"\n",encoding="utf-8")
 fixture_manifest={"temporary_path":str(FIXTURE),"value_sha256":digest(fixture_value),
  "value_bytes":len(fixture_value.encode("utf-8")),"label":"sqli","domain_profile":fixture["domain"],
  "group_sha256":fixture["group"],"old_frozen_decision":False,"candidate_decision":True,
  "candidate_score":float(sup_s[fixture_index]),"candidate_threshold":float(sup_thr),
  "usage":"isolated IDS scorer input only; never sent to Juice Shop"}
 met=lambda scores,thr:prior.evaluate(labels,scores,thr,present,groups)
 old_met=met(old_s,0.20708153611682614);prev_met=met(prev_s,0.5692707254805902)
 no_met=met(no_s,no_thr);sup_met=met(sup_s,sup_thr);or_met=prior.metrics_from_flags(labels,or_f,groups)
 ov_op=prior.decision_overlap(labels,old_f,prev_f,range(len(labels)))
 ov_os=prior.decision_overlap(labels,old_f,sup_f,range(len(labels)))
 ov_ns=prior.decision_overlap(labels,no_f,sup_f,range(len(labels)))
 def val_one(vec,model,r):
  return 0.0 if not r["present"] else float(model.predict_proba(vec.transform([r["value"]]))[0,1])
 def lat(fn,rs,n=300):
  if not rs:return {"p50_ms":None,"p95_ms":None,"samples":0}
  for r in rs[:10]:fn(r)
  t=[]
  for i in range(n):
   t0=time.perf_counter_ns();fn(rs[i%len(rs)]);t.append((time.perf_counter_ns()-t0)/1e6)
  return {"p50_ms":float(np.percentile(t,50)),"p95_ms":float(np.percentile(t,95)),"samples":n}
 latency={"old_frozen":lat(old_score,ev),
  "previous_input_only":lat(lambda r:val_one(prev_vec,prev_model,r),ev),
  "same_setup_without_superviz":lat(lambda r:val_one(no_vec,no_model,r),ev),
  "same_setup_with_superviz":lat(lambda r:val_one(sup_vec,sup_model,r),ev),
  "old_or_new_total":lat(lambda r:old_score(r)+val_one(sup_vec,sup_model,r),ev)}
 group_metrics={}
 for name,flags in (("old_frozen",old_f),("previous_input_only",prev_f),
  ("same_setup_without_superviz",no_f),("same_setup_with_superviz",sup_f),("old_or_new",or_f)):
  by={}
  for g in sorted(set(groups)):
   ids=[i for i,(gg,ll) in enumerate(zip(groups,labels)) if gg==g and ll=="sqli"]
   if ids:by[g]={"positive_count":len(ids),"detected":sum(flags[i] for i in ids),
    "recall":sum(flags[i] for i in ids)/len(ids),"no_score_positives":sum(not present[i] for i in ids)}
  group_metrics[name]=by
 report={"status":"DEVELOPMENT_ONLY_NO_FINAL_EVALUATION","scope":"SQLi only","record":RECORD,
  "archive_md5":md5,"archive_sha256":archive_sha,"group_split_sha256":file_digest(OUT_GROUP,"sha256"),
  "sample_split_sha256":split_sha,
  "input_contract":{"old":"GET plus bounded /rest/products/search?q=<encoded decoded value>, empty body",
   "input_only":"same decoded scalar after 200 JavaScript UTF-16-unit app truncation and 2048-byte UTF-8 cap",
   "no_usable_value":"no score; positive counted as miss for every model",
   "excluded_features":["domain","route","parameter name","query_template_id","attack_id","attack_status","attack_stage","attack_technique"],
   "simulated_source_profile":True},
  "heldout_development_profile":{"domain":HOLDOUT,"real_app":False,"sample_rows":len(ev),
   "labels":dict(Counter(labels)),"no_score_by_label":dict(Counter(r["label"] for r in ev if not r["present"])),
   "full_release_no_score_by_label":{"sqli":audit["class_and_value_coverage_by_domain"][HOLDOUT]["no_score_after_staging_preprocessing"].get("attack",0),
    "benign":audit["class_and_value_coverage_by_domain"][HOLDOUT]["no_score_after_staging_preprocessing"].get("normal",0)},
   "full_release_no_score_positive_misses":audit["class_and_value_coverage_by_domain"][HOLDOUT]["no_score_after_staging_preprocessing"].get("attack",0),
   "sample_metric_scope":"group-capped, privacy/source-overlap/duplicate-filtered sample; full-release no-score positives are separate misses",
   "full_release_counts":audit["class_and_value_coverage_by_domain"][HOLDOUT]},
  "models":{
   "old_frozen":{"version":"v1-17914f353edfc958","threshold":0.20708153611682614,"metrics":old_met},
   "previous_input_only":{"fingerprint":p_c["model_fingerprint"],"threshold":p_c["threshold"],"metrics":prev_met},
   "same_setup_without_superviz":{"algorithm":spec,"threshold_from_calibration_only":no_thr,
    "fingerprint":prior.state_hash(no_vec,no_model),"training_rows":len(base_x),
    "calibration_metrics":no_cal,"calibration_recall_95_met":no95,"development_metrics":no_met},
   "same_setup_with_superviz":{"algorithm":spec,"threshold_from_calibration_only":sup_thr,
    "fingerprint":sup_fingerprint,"training_rows":len(base_x)+len(add_x),
    "superviz_training_rows":len(add_x),"calibration_metrics":sup_cal,
    "calibration_recall_95_met":sup95,"development_metrics":sup_met,
    "package":{"model_sha256":package["model_sha256"],"vectorizer_sha256":package["vectorizer_sha256"],
     "contract_sha256":file_digest(PACKAGE_DIR/"contract.json","sha256")}},
   "old_or_new":{"decision":"old frozen OR Superviz-trained candidate","metrics":or_met,
    "latency_is_total_for_both":True}},
  "overlap":{"old_vs_previous":ov_op,"old_vs_superviz_candidate":ov_os,
   "same_setup_without_vs_with_superviz":ov_ns,
   "new_unique_sqli_vs_old":ov_os["sqli"]["only_new"],
   "new_unique_benign_alerts_vs_old":ov_os["benign"]["only_new"]},
  "scoring_latency_ms":latency,"positive_group_metrics":group_metrics,"staging_fixture":fixture_manifest,
  "limits":{"domain_is_simulated_not_app":True,"new_thresholds_calibrated_only":True,
   "heldout_domain_not_used_for_fit_or_tuning":True,"acceptance_gate_not_claimed":True,
   "private_splits_and_original_holdouts_untouched":True}}
 if OUT_REPORT.exists():raise RuntimeError("Comparison report exists; refusing overwrite.")
 OUT_REPORT.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
 print(json.dumps({"status":report["status"],"audit":str(OUT_AUDIT),"group_plan":str(OUT_GROUP),
  "split":str(OUT_SPLIT),"comparison":str(OUT_REPORT),"split_sha256":split_sha,
  "report_sha256":file_digest(OUT_REPORT,"sha256"),"rows_by_domain":audit["source_rows_by_domain"],
  "nonempty_by_domain":{d:audit["class_and_value_coverage_by_domain"][d]["nonempty_after_staging_preprocessing"] for d in DOMAIN_ORDER},
  "duplicates":audit["duplicates_after_staging_preprocessing"],"source_overlap":audit["known_source_overlap"],
  "model_metrics":{k:v.get("metrics",v.get("development_metrics")) for k,v in report["models"].items()},
  "new_unique_sqli_vs_old":ov_os["sqli"]["only_new"],"new_unique_benign_vs_old":ov_os["benign"]["only_new"]},indent=2),flush=True)
 conn.close()

if __name__=="__main__":
 with threadpool_limits(limits=1):run()
