"""Development JDK oracle for actual private-nest capture and original DFU calls."""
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
    inputs=[]
    def pin(ref):
        actual=artifact(ref['path']);assert all(actual['digest'][k]==ref['digest'][k]for k in('size','sha256'))
        if actual not in inputs:inputs.append(actual)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes())
    records=[g for g in ns['new_normal_additions']if g['contract']['rule']=='normal-lambda-private-nest-instance-reference-v1'];assert records
    assert all(g['contract']['host']['name']=='com/mojang/serialization/codecs/RecordCodecBuilder$Instance'and len(g['contract']['instantiated_arguments'])==1 for g in records)
    jars_by_path={r['path']:r for r in source['inputs']if r['path'].endswith('datafixerupper-8.0.16.jar')};[dfu]=[pin(r)for r in jars_by_path.values()]
    libraries=next(p for p in dfu.parents if p.name=='libraries');assert libraries.is_relative_to(ROOT/'.boom/cache/server')
    jars=sorted(libraries.rglob('*.jar'));assert dfu in jars
    for path in jars:pin(artifact(path))
    java=args.jdk/'bin/java.exe';javac=args.jdk/'bin/javac.exe';fixture=ROOT/'tests/fixtures/CapturedNestLambdaOracle.java'
    for path in(__file__,fixture,java,javac):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);classes=out/'classes';classes.mkdir()
    classpath=';'.join(str(p)for p in jars)
    def command(argv,name):
        result=subprocess.run(argv,cwd=out,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace',timeout=45,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        (out/(name+'.log')).write_text(result.stdout,encoding='utf8');assert result.returncode==0,(name,result.stdout)
        return result.stdout
    command([str(javac),'-encoding','UTF-8','-cp',classpath,'-d',str(classes),str(fixture)],'compile');cases=[]
    for record in records:
        plan=record['contract'];generated=pin(record['class_file']);cp=plan['constant']
        output=command([str(java),'-cp',str(classes)+';'+classpath,'CapturedNestLambdaOracle',str(generated),plan['implementation']['name'],plan['implementation']['descriptor'],plan['instantiated_arguments'][0]],'run-'+str(cp))
        result=json.loads(output.strip());assert result['verified']and result['reference_only']and result['cases']==len(plan['captures'])+3
        cases.append(dict(CP=cp,cases=result['cases'],generated_Class=record['class_file']))
    for ref in inputs:pin(ref)
    receipt=dict(verified=True,cases=sum(r['cases']for r in cases),sites=cases,inputs=inputs,inputs_before_after_equal=True,
        development_JDK_original_private_methods_executed=True,result_scope='capture identity, fresh allocation, original failure class, result Class and MapEncoder key list',
        delivery_game_runtime_is_JVM=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,reference_cases=receipt['cases'],private_sites=len(cases),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output','jdk'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
