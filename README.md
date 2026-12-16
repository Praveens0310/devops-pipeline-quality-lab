# DevOps Pipeline Quality Lab

Local, synthetic lab closing entry-level DevOps gaps honestly:

- **SAST-style gate** (`pipeline_gate.py`): Python AST checks for banned calls
  (`eval`/`exec`/`os.system`/`pickle.loads`) and hardcoded secrets — the same
  idea as a SonarQube quality gate, implemented locally. SonarQube itself is
  **not** claimed.
- **Artifact packaging**: tar.gz build with per-file SHA-256 manifest and a
  retention/prune plan — Artifactory-style registry behaviour simulated
  locally; Artifactory itself is **not** claimed.
- **Metrics summary**: mean/p95/max over synthetic pipeline-duration samples.
- **CI configs authored and validated locally**: GitHub Actions, GitLab CI
  and Azure Pipelines YAML in `ci/` (parsed/checked by tests). GitLab and
  Azure DevOps services were **not** run or claimed.
- **Ansible-style playbook** in `ansible/site.yml`, YAML-validated only, never
  applied to a host. No Puppet/Chef claimed.
- **Ubuntu vs RHEL package-name mapping** reference (authored; RHEL fleet
  administration not claimed — Ubuntu is daily personal-laptop use).

No Docker/Kubernetes, Cloudflare, enterprise cloud, 4G/5G network or
team-leadership experience is claimed. Tests: `python3 test_pipeline_gate.py` (6/6).
