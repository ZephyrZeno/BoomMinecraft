"""Compare the generated ASCII predicate with its original development JDK body."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import subprocess

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('int_predicate_JDK_IO',ROOT/'scripts/original-source-delta.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)

def run(args):
    source_ref=A.artifact(args.source);source=json.loads(A.checked(source_ref).read_bytes())
    ns=json.loads(A.checked(source['namespace']).read_bytes())
    g,=[r for r in ns['new_normal_additions']if r['contract']['host']['class_id']==7212 and r['contract']['constant']==419]
    plan=g['contract'];assert plan['captures']==[]and plan['sam_descriptor']=='(I)Z'and plan['implementation']['reference_kind']==6
    assert plan['implementation_member']['method']==72198 and plan['implementation_member']['access']==4106
    generated=A.checked(g['class_file']);fixture=ROOT/'tests/fixtures/IntPredicateLambdaOracle.java'
    java,javac=args.jdk/'bin/java.exe',args.jdk/'bin/javac.exe'
    inputs=[source_ref,source['namespace'],g['class_file'],A.artifact(__file__),A.artifact(fixture),A.artifact(java),A.artifact(javac)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    classes=out/'classes';classes.mkdir()
    def command(argv,name):
        with(out/(name+'.log')).open('xb')as log:
            result=subprocess.run(argv,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        text=(out/(name+'.log')).read_text(encoding='utf8',errors='replace')
        assert result.returncode==0,(name,text)
        return text
    command([str(javac),'--patch-module','java.base='+str(fixture.parent),'-encoding','UTF-8','-d',str(classes),str(fixture)],'compile')
    output=command([str(java),'--patch-module','java.base='+str(classes),'-m','java.base/java.util.regex.IntPredicateLambdaOracle',str(generated),plan['implementation']['name'],plan['host']['origin']['sha256'],g['class_file']['digest']['sha256']],'run')
    result=json.loads(output.strip());assert result['verified']and result['cases']==272 and result['reference_only']and not result['original_game_executed']
    for ref in inputs:A.checked(ref)
    proof=dict(result,source=source_ref,namespace=source['namespace'],generated_Class=g['class_file'],implementation_UID=72198,actual_JDK_host_SHA256=plan['host']['origin']['sha256'],development_helper_in_original_module=True,installed_JDK_files_modified=False,inputs=inputs,inputs_before_after_equal=True,shipping_runtime_admitted=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=272,receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True);parser.add_argument('--jdk',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())
