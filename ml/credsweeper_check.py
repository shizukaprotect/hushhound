"""Second, independent check: Samsung CredSweeper's test samples (MIT License).

The samples are small files written to exercise CredSweeper's rules; tests/data/output.json
lists what CredSweeper reports on them with its ML filter on. This script counts how many of
those findings each scanner reports on the same line. It measures coverage of the formats
another team considers credentials, not precision: lines outside output.json are unlabeled.

    git clone https://github.com/Samsung/CredSweeper /tmp/CredSweeper
    git -C /tmp/CredSweeper checkout 9427b8817585b43b18baf62d8f702af9c0330262
    HUSHHOUND=./hushhound python3 ml/credsweeper_check.py /tmp/CredSweeper

Paths to other scanners come from GITLEAKS, TRUFFLEHOG, NOSEYPARKER and KINGFISHER; a scanner
whose variable is unset is skipped. Nothing is trained on these samples.
"""
import json, os, shutil, subprocess, sys, tempfile
REPO = sys.argv[1]
S = os.path.join(REPO, "tests", "samples")
d = json.load(open(os.path.join(REPO, "tests", "data", "output.json")))
TMP = tempfile.mkdtemp()
items=[]; weird=0
for x in d:
    ls={(l["path"].replace("./tests/samples/", "", 1),l["line_num"]) for l in x["line_data_list"]}
    if not all(os.path.isfile(os.path.join(S,p)) for p,_ in ls): weird+=1; continue
    items.append((x["rule"],ls))
truth=set().union(*(ls for _,ls in items))
other=[ls for r,ls in items if r!="UUID"]
def rel(p): 
    p=os.path.relpath(p,S) if os.path.isabs(p) else p
    return p[2:] if p.startswith("./") else p
def hh(mode):
    out=subprocess.run([os.environ["HUSHHOUND"],"scan","--no-git","--exit-zero","--format","json","--ml",mode,S],capture_output=True,text=True).stdout
    # a secret repeated in one file is one finding listing all its lines
    return {(rel(f["file"]),n) for f in json.loads(out) for n in (f.get("lines") or [f.get("line",0)])}
def gl():
    subprocess.run([os.environ["GITLEAKS"],"dir",S,"--no-banner","--exit-code","0","-r",TMP+"/gl.json","-f","json","--log-level","error"],capture_output=True)
    return {(rel(f["File"]),f["StartLine"]) for f in json.load(open(TMP+"/gl.json"))}
def th():
    out=subprocess.run([os.environ["TRUFFLEHOG"],"filesystem",S,"--no-verification","--json","--no-update"],capture_output=True,text=True).stdout
    r=set()
    for l in out.splitlines():
        if l.startswith('{"SourceMetadata"'):
            m=json.loads(l)["SourceMetadata"]["Data"]["Filesystem"]; r.add((rel(m["file"]),m.get("line",0)))
    return r
def np_():
    shutil.rmtree(TMP+"/npds",ignore_errors=True)
    subprocess.run([os.environ["NOSEYPARKER"],"scan","-d",TMP+"/npds","--git-history","none","-q",S],capture_output=True)
    subprocess.run([os.environ["NOSEYPARKER"],"report","-d",TMP+"/npds","-f","json","-o",TMP+"/np.json"],capture_output=True)
    r=set()
    for f in json.load(open(TMP+"/np.json")):
        for m in f["matches"]:
            for pr in m["provenance"]:
                if pr.get("path"): r.add((rel(pr["path"]),m["location"]["source_span"]["start"]["line"]))
    return r
def kf(extra):
    subprocess.run([os.environ["KINGFISHER"],"scan",S,"--no-validate","--git-history","none","--no-update-check","-f","jsonl","-o",TMP+"/kf.jsonl","-q"]+extra,capture_output=True)
    r=set()
    for l in open(TMP+"/kf.jsonl"):
        try: x=json.loads(l)
        except: continue
        if "finding" in x: r.add((rel(x["finding"]["path"]),int(x["finding"]["line"])))
    return r
tools=[("hushhound",lambda:hh("confident")),("hushhound --ml all",lambda:hh("all")),("gitleaks",gl),("trufflehog",th),("Nosey Parker",np_),("Kingfisher",lambda:kf([])),("Kingfisher (low)",lambda:kf(["--confidence","low"]))]
print(f"findings {len(items)} (without UUID {len(other)}), skipped {weird} inside archives")
res=[]
for n,f in tools:
    try: got=f()
    except KeyError: continue  # scanner not configured
    except Exception as e: print(n,"failed",e); continue
    tp=sum(1 for _,ls in items if ls&got); rec=tp/len(items); rec2=sum(1 for ls in other if ls&got)/len(other); extra=len(got-truth)
    res.append(dict(tool=n,found=tp,recall=round(rec,3),recall_no_uuid=round(rec2,3),unlabeled=extra))
    print(f"{n:22s} recall {rec:.3f}  w/o UUID {rec2:.3f}  hits {tp}  unlabeled lines {extra}",flush=True)
json.dump(res,open(TMP+"/res.json","w"),indent=1)
