"""Compare the actual aya predicate Class with its original development JDK body."""
from pathlib import Path
import argparse
import importlib.util
import json
import subprocess

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('reference_predicate_JDK_IO',ROOT/'scripts/original-source-delta.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)

def run(args):
    source_ref=A.artifact(args.source);source=json.loads(A.checked(source_ref).read_bytes())
    ns=json.loads(A.checked(source['namespace']).read_bytes())
    g,=[row for row in ns['new_normal_additions']if row['contract']['host']['class_id']==22251 and row['contract']['constant']==179]
    plan=g['contract'];assert plan['captures']==[]and plan['sam_descriptor']=='(Layb;)Z'and plan['implementation_member']['method']==184536
    library_roots={parent for ref in source['inputs']if ref['path'].endswith('.jar')for parent in Path(ref['path']).parents if parent.name=='libraries'}
    assert len(library_roots)==1
    library_root,=library_roots;assert library_root.is_dir()and library_root.is_relative_to(ROOT/'.boom/cache/server')
    jars=sorted(set(library_root.rglob('*.jar'))|{A.checked(ref)for ref in source['inputs']if ref['path'].endswith('.jar')})
    assert jars
    java,javac=args.jdk/'bin/java.exe',args.jdk/'bin/javac.exe'
    fixture=ROOT/'tests/fixtures/ReferencePredicateLambdaOracle.java';generated=A.checked(g['class_file'])
    inputs=[source_ref,source['namespace'],g['class_file'],A.artifact(__file__),A.artifact(fixture),A.artifact(java),A.artifact(javac),*[A.artifact(path)for path in jars]]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    classes=out/'classes';classes.mkdir();classpath=';'.join(map(str,jars));commands=[]
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:
            result=subprocess.run(argv,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        text=(out/(name+'.log')).read_text(encoding='utf8',errors='replace');assert result.returncode==0,(name,text)
        commands.append(dict(argv=argv,exit_code=result.returncode,log=A.artifact(out/(name+'.log'))));return text
    command([str(javac),'-encoding','UTF-8','-d',str(classes),str(fixture)],'compile')
    output=command([str(java),'-cp',str(classes)+';'+classpath,'boom.development.ReferencePredicateLambdaOracle',str(generated),plan['host']['name'].replace('/','.'),plan['implementation']['name'],plan['sam_name'],plan['sam_descriptor'],plan['factory_descriptor'],plan['host']['origin']['sha256'],g['class_file']['digest']['sha256']],'run')
    result=json.loads(output.strip());assert result['verified']and result['cases']==6 and result['reference_only']and not result['original_game_executed']
    for ref in inputs:A.checked(ref)
    receipt=dict(result,source=source_ref,generated_Class=g['class_file'],implementation_UID=184536,original_host_SHA256=plan['host']['origin']['sha256'],same_original_loader_module_nest_checked=True,commands=commands,inputs=inputs,inputs_before_after_equal=True,shipping_runtime_admitted=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=6,receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','jdk','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
