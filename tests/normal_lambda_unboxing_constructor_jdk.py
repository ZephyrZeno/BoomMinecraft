"""Development JDK oracle for actual emitted public-constructor Class bytes."""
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
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());[g]=[r for r in ns['new_normal_additions']if r['contract']['constant']==1307]
    assert g['contract']['implementation']['owner']=='org/joml/AxisAngle4f'
    generated=pin(g['class_file']);jars={r['path']:r for r in source['inputs']if r['path'].endswith('joml-1.10.5.jar')};[jar]=[pin(r)for r in jars.values()]
    java=args.jdk/'bin/java.exe';javac=args.jdk/'bin/javac.exe';fixture=ROOT/'tests/fixtures/UnboxingConstructorOracle.java'
    for path in(__file__,fixture,java,javac):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);classes=out/'classes';classes.mkdir()
    def command(argv,name):
        result=subprocess.run(argv,cwd=out,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace',timeout=45)
        (out/(name+'.log')).write_text(result.stdout,encoding='utf8');assert result.returncode==0,(name,result.stdout)
        return result.stdout
    command([str(javac),'-encoding','UTF-8','-cp',str(jar),'-d',str(classes),str(fixture)],'compile')
    result=json.loads(command([str(java),'-cp',str(classes)+';'+str(jar),'UnboxingConstructorOracle',str(generated)],'run').strip())
    assert result['verified']and result['cases']==13 and not result['original_game_executed']
    for ref in inputs:pin(ref)
    receipt=dict(verified=True,cases=13,generated_Class=g['class_file'],inputs=inputs,inputs_before_after_equal=True,
        fixture_lookup_used_for_public_constructor_bytecode_only=True,original_Minecraft_host_access_not_proven_by_oracle=True,
        original_Minecraft_classes_on_JVM_classpath=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,reference_cases=13,receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output','jdk'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
