"""Load the emitted private-interface Class in the development JDK only.

This isolated oracle runs original DFU methods to check private nestmate access,
capture identity, String results and null ordering. It is no JVM game fallback.
"""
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
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());[record]=ns['new_normal_additions']
    assert record['contract']['host']['name']=='com/mojang/serialization/Codec'and record['contract']['implementation']['reference_kind']==9
    generated=pin(record['class_file']);jar_refs={r['path']:r for r in source['inputs']if r['path'].endswith('datafixerupper-8.0.16.jar')}
    [dfu]=[pin(r)for r in jar_refs.values()];libraries=next(p for p in dfu.parents if p.name=='libraries')
    assert libraries.is_relative_to(ROOT/'.boom/cache/server')
    jars=sorted(libraries.rglob('*.jar'));assert dfu in jars
    for path in jars:pin(artifact(path))
    java=args.jdk/'bin/java.exe';javac=args.jdk/'bin/javac.exe';fixture=ROOT/'tests/fixtures/PrivateInterfaceLambdaOracle.java'
    for path in(__file__,fixture,java,javac):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);classes=out/'classes';classes.mkdir()
    classpath=';'.join(str(p)for p in jars)
    def command(argv,name):
        result=subprocess.run(argv,cwd=out,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace',timeout=45)
        (out/(name+'.log')).write_text(result.stdout,encoding='utf8');assert result.returncode==0,(name,result.stdout)
        return result.stdout
    command([str(javac),'-encoding','UTF-8','-cp',classpath,'-d',str(classes),str(fixture)],'compile')
    output=command([str(java),'-cp',str(classes)+';'+classpath,'PrivateInterfaceLambdaOracle',str(generated),record['contract']['implementation']['name']],'run')
    result=json.loads(output.strip());assert result['verified']and result['cases']==19 and result['reference_only']and not result['original_game_executed']
    for ref in inputs:pin(ref)
    receipt=dict(verified=True,cases=19,generated_Class=record['class_file'],inputs=inputs,inputs_before_after_equal=True,
        original_private_interface_methods_executed_in_development_JDK=True,delivery_game_runtime_is_JVM=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,reference_cases=19,receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output','jdk'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
