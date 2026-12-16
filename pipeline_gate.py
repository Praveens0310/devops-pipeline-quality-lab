"""Local DevOps pipeline quality gate (synthetic lab).
Stages: SAST-style AST checks, artifact packaging with SHA-256 manifest,
metrics summary, and CI config validation (GitHub/GitLab/Azure YAML authored
and parsed locally only -- no GitLab/Azure DevOps/SonarQube/Artifactory
service is contacted or claimed)."""
import ast, hashlib, json, os, tarfile, io

BANNED = {"eval","exec","os.system","subprocess.call","pickle.loads"}

def sast_scan(source: str):
    tree = ast.parse(source); findings=[]
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = ast.unparse(node.func) if hasattr(ast,"unparse") else ""
            if name in BANNED:
                findings.append({"rule":"banned-call","call":name,"line":node.lineno})
        if isinstance(node, ast.Constant) and isinstance(node.value,str) and "password=" in node.value.lower():
            findings.append({"rule":"hardcoded-secret","line":node.lineno})
    return findings

def package_artifact(files: dict, version: str):
    buf=io.BytesIO(); manifest={}
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in sorted(files.items()):
            data=content.encode(); manifest[name]=hashlib.sha256(data).hexdigest()
            info=tarfile.TarInfo(name); info.size=len(data)
            tar.addfile(info, io.BytesIO(data))
    blob=buf.getvalue()
    return {"version":version,"sha256":hashlib.sha256(blob).hexdigest(),
            "size_bytes":len(blob),"files":manifest}

def retention_plan(artifacts, keep=3):
    ordered=sorted(artifacts, key=lambda a:a["version"], reverse=True)
    return {"keep":[a["version"] for a in ordered[:keep]],
            "prune":[a["version"] for a in ordered[keep:]]}

def metrics_summary(samples):
    if not samples: return {"count":0}
    vals=sorted(samples); n=len(vals)
    return {"count":n,"mean":round(sum(vals)/n,3),"p95":vals[min(n-1,int(0.95*n))],"max":vals[-1]}

def validate_ci_config(text, required_keys):
    # Minimal YAML-subset check: required top-level keys present, no tabs.
    if "\t" in text: return {"valid":False,"reason":"tab indentation"}
    keys={line.split(":")[0].strip() for line in text.splitlines()
          if line and not line[0].isspace() and ":" in line}
    missing=[k for k in required_keys if k not in keys]
    return {"valid":not missing,"missing":missing,"keys":sorted(keys)}

def os_package_map():
    # Ubuntu (apt) vs RHEL-family (dnf) package-name mapping, authored reference.
    return {"python3-dev":{"ubuntu":"python3-dev","rhel":"python3-devel"},
            "build-essential":{"ubuntu":"build-essential","rhel":"gcc make"},
            "libssl-dev":{"ubuntu":"libssl-dev","rhel":"openssl-devel"}}
