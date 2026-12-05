"""Run pinned original record and ObjectMethods semantics on a development JDK."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    inputs=[];outputs=[];commands=[]
    def pin(ref):
        current=artifact(ref['path']);assert all(current['digest'][k]==ref['digest'][k]for k in('size','sha256'))
        if current not in inputs:inputs.append(current)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());plans=json.loads(pin(source['contracts']).read_bytes())['contracts'];p=plans[0]
    [dfu]=[pin(r)for r in source['inputs']if r['path'].endswith('datafixerupper-8.0.16.jar')]
    libraries=next(v for v in dfu.parents if v.name=='libraries');assert libraries.is_relative_to(ROOT/'.boom/cache/server');jars=sorted(libraries.rglob('*.jar'))
    for path in jars:pin(artifact(path))
    java=args.jdk/'bin/java.exe';javac=args.jdk/'bin/javac.exe';fixture=ROOT/'tests/fixtures/RecordObjectMethodsOracle.java'
    for path in(__file__,fixture,java,javac):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);classes=out/'classes';classes.mkdir();cp=';'.join(str(v)for v in jars)
    def command(argv,name):
        result=subprocess.run(argv,cwd=out,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace',timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        log=out/(name+'.log');log.write_text(result.stdout,encoding='utf8');outputs.append(artifact(log));commands.append(dict(argv=argv,exit_code=result.returncode,stdout=outputs[-1]));assert result.returncode==0,(name,result.stdout)
        return result.stdout
    command([str(javac),'-encoding','UTF-8','-cp',cp,'-d',str(classes),str(fixture)],'compile');outputs +=[artifact(v)for v in classes.glob('*.class')]
    expected=[p['bootstrap_member']['class_sha256'],p['host']['origin']['sha256'],p['reference_targets']['toString']['class_sha256'],p['reference_targets']['equals']['class_sha256']]
    result=json.loads(command([str(java),'-cp',str(classes)+';'+cp,'RecordObjectMethodsOracle',*expected],'reference').strip())
    assert result['verified']and result['source_class_digests_checked']==4
    for ref in inputs:pin(ref)
    for ref in outputs:assert artifact(ref['path'])==ref
    value=dict(verified=True,cases=result['cases'],source_Class_digests_checked=4,commands=commands,outputs=outputs,inputs=inputs,inputs_before_after_equal=True,
        original_record_and_ObjectMethods_executed_in_development_JDK=True,delivery_game_runtime_is_JVM=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=result['cases'],receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','jdk','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
