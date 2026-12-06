"""Development JDK comparisons for shared and exact int/float Class programs."""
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
        actual=artifact(ref['path']);assert all(actual['digest'][k]==ref['digest'][k]for k in('size','sha256'))
        if actual not in inputs:inputs.append(actual)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes())
    include_all=getattr(args,'all_sites',False)
    records=ns['new_normal_additions']if include_all else[g for g in ns['new_normal_additions']if g['contract']['rule']in('normal-lambda-shared-static-reference-v1','normal-lambda-static-exact-primitive-v1')]
    assert records if include_all else len(records)==6
    jar_refs={r['path']:r for r in source['inputs']if r['path'].endswith('datafixerupper-8.0.16.jar')};[dfu]=[pin(r)for r in jar_refs.values()]
    libraries=next(p for p in dfu.parents if p.name=='libraries');assert libraries.is_relative_to(ROOT/'.boom/cache/server');jars=sorted(set(libraries.rglob('*.jar'))|{pin(r)for r in source['inputs']if r['path'].endswith('.jar')})
    for path in jars:pin(artifact(path))
    java=args.jdk/'bin/java.exe';javac=args.jdk/'bin/javac.exe';fixture=ROOT/'tests/fixtures/StaticCohortLambdaOracle.java'
    for path in(__file__,fixture,java,javac):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);classes=out/'classes';classes.mkdir();classpath=';'.join(str(p)for p in jars)
    def command(argv,name):
        result=subprocess.run(argv,cwd=out,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace',timeout=45,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        log=out/(name+'.log');log.write_text(result.stdout,encoding='utf8');outputs.append(artifact(log));commands.append(dict(argv=argv,exit_code=result.returncode,stdout=outputs[-1]));assert result.returncode==0,(name,result.stdout)
        return result.stdout
    command([str(javac),'-encoding','UTF-8','-cp',classpath,'-d',str(classes),str(fixture)],'compile');outputs +=[artifact(p)for p in classes.rglob('*.class')];cases=[]
    for g in records:
        plan=g['contract'];generated=pin(g['class_file']);cp=plan['constant'];impl=plan['implementation']
        result=json.loads(command([str(java),'-cp',str(classes)+';'+classpath,'boom.development.StaticCohortLambdaOracle',str(generated),impl['owner'],impl['name'],impl['descriptor'],plan['instantiated_arguments'][0]if plan['instantiated_arguments']else'',plan['host']['name']],'run-'+str(cp)).strip())
        capture_variants=12 if 'F'in plan['captures']else 6 if 'I'in plan['captures']else 1
        SAM_variants=14 if plan['instantiated_arguments']==['Ljava/lang/Float;']else 4 if plan['sam_arguments']else 1
        expected=capture_variants*SAM_variants*(3 if 'Ljava/util/function/Function;'in plan['captures']else 1)
        assert result['verified']and result['reference_only']and result['cases']==expected
        assert result['float_capture_raw_bits_checked']==('F'in plan['captures'])
        assert result['lookup_host_sha256']==plan['host']['origin']['sha256']and result['implementation_owner_sha256']==plan['implementation_member']['class_sha256']
        cases.append(dict(CP=cp,cases=expected,generated_Class=g['class_file'],loaded_original_Class_hashes_checked=True))
    for ref in inputs:pin(ref)
    for ref in outputs:assert artifact(ref['path'])==ref
    value=dict(verified=True,cases=sum(r['cases']for r in cases),sites=cases,commands=commands,outputs=outputs,inputs=inputs,inputs_before_after_equal=True,
        original_static_methods_executed_in_development_JDK=True,original_lookup_host_preserved=True,loaded_original_Class_hashes_checked=True,all_proposed_sites_included=include_all,Function_capture_scenarios=['value','null','throw']if any('Ljava/util/function/Function;'in g['contract']['captures']for g in records)else[],delivery_game_runtime_is_JVM=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,reference_cases=value['cases'],feature_sites=len(cases),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output','jdk'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--all-sites',action='store_true')
    run(parser.parse_args())
