"""Check emitted MapCodec private REF5 Class bytes in an isolated development JDK."""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess
ROOT = Path(__file__).resolve().parents[1]


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    inputs = []
    def pin(ref):
        current = artifact(ref['path'])
        assert all(current['digest'][key] == ref['digest'][key] for key in ('size','sha256'))
        if current not in inputs:
            inputs.append(current)
        return Path(ref['path'])
    source = json.loads(pin(artifact(args.source)).read_bytes())
    ns = json.loads(pin(source['namespace']).read_bytes())
    g, = [g for g in ns['new_normal_additions'] if g['contract']['host']['name'] == 'com/mojang/serialization/MapCodec' and g['contract']['constant'] == 79]
    p = g['contract']
    assert p['implementation']['reference_kind'] == 5 and p['implementation_member']['access'] == 4098
    assert p['captures'] == ['Lcom/mojang/serialization/MapCodec;'] and p['sam_name'] == 'get'
    generated = pin(g['class_file'])
    jar_refs = {ref['path']:ref for ref in source['inputs'] if ref['path'].endswith('datafixerupper-8.0.16.jar')}
    dfu, = [pin(ref) for ref in jar_refs.values()]
    libraries = next(path for path in dfu.parents if path.name == 'libraries')
    assert libraries.is_relative_to(ROOT/'.boom/cache/server')
    jars = sorted(libraries.rglob('*.jar'))
    assert dfu in jars
    for path in jars:
        pin(artifact(path))
    java,javac = args.jdk/'bin/java.exe',args.jdk/'bin/javac.exe'
    fixture = ROOT/'tests/fixtures/PrivateInstanceLambdaOracle.java'
    for path in (__file__,fixture,java,javac):
        pin(artifact(path))
    out = args.output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    out.mkdir(parents=True)
    classes = out/'classes'
    classes.mkdir()
    classpath = ';'.join(str(path) for path in jars)
    def command(argv,name):
        with (out/(name+'.log')).open('xb') as log:
            result = subprocess.run(argv,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=45,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode == 0,(name,(out/(name+'.log')).read_text(encoding='utf-8',errors='replace'))
        return (out/(name+'.log')).read_text(encoding='utf-8',errors='replace')
    command([str(javac),'-encoding','UTF-8','-cp',classpath,'-d',str(classes),str(fixture)],'compile')
    output = command([str(java),'-cp',str(classes)+';'+classpath,'PrivateInstanceLambdaOracle',str(generated),p['implementation']['name']],'run')
    result = json.loads(output.strip())
    assert result['verified'] and result['cases'] == 7 and result['reference_only'] and not result['original_game_executed']
    for ref in inputs:
        pin(ref)
    proof = dict(verified=True,cases=7,generated_Class=g['class_file'],original_member=p['implementation_member'],
        original_private_method_executed_in_development_JDK=True,actual_private_lookup_nestmate_access=True,
        native_original_business_SAM_proven=False,delivery_game_runtime_is_JVM=False,
        original_game_executed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False)
    path = out/'verification.json'
    path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(dict(verified=True,reference_cases=7,receipt=artifact(path))),flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source','jdk','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
