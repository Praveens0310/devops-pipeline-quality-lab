from pipeline_gate import *
def test_sast_flags_banned_and_secret():
    f=sast_scan("eval(x)\ny='password=hunter2'\nprint(1)")
    assert {x['rule'] for x in f}=={'banned-call','hardcoded-secret'}
def test_sast_clean():
    assert sast_scan("def add(a,b):\n return a+b")==[]
def test_artifact_manifest_and_retention():
    a=package_artifact({'app.py':'print(1)','README.md':'hi'},'1.0.0')
    assert len(a['sha256'])==64 and set(a['files'])=={'app.py','README.md'}
    plan=retention_plan([{'version':v} for v in ['1.0.0','1.1.0','1.2.0','1.3.0']],keep=2)
    assert plan=={'keep':['1.3.0','1.2.0'],'prune':['1.1.0','1.0.0']}
def test_metrics():
    m=metrics_summary([10,20,30,40]); assert m['count']==4 and m['mean']==25.0 and m['max']==40
def test_ci_validation():
    assert validate_ci_config("stages:\n  - test\ntest:\n  script: pytest\n",['stages','test'])['valid']
    assert not validate_ci_config("trigger:\n- main\n",['stages'])['valid']
def test_os_map():
    assert os_package_map()['libssl-dev']['rhel']=='openssl-devel'
if __name__=='__main__':
    for n,f in sorted(globals().items()):
        if n.startswith('test_'): f(); print('PASS',n)
    print('6/6 tests passed')
