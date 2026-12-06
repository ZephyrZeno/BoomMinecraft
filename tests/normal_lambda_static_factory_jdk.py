"""Load every generated Class and factory without executing original business SAMs."""
from pathlib import Path
import argparse,hashlib,json,subprocess

ROOT=Path(__file__).resolve().parents[1]
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    inputs=[]
    def pin(ref):
        actual=artifact(ref['path']);assert all(actual['digest'][key]==ref['digest'][key]for key in('size','sha256'))
        if 'sha1'in ref['digest']:
            with Path(ref['path']).open('rb')as stream:assert hashlib.file_digest(stream,'sha1').hexdigest()==ref['digest']['sha1']
        if ref not in inputs:inputs.append(ref)
        return Path(ref['path'])
    source=json.loads(pin(artifact(args.source)).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions'];assert source['verified']and records
    jars={ref['path']:ref for ref in source['inputs']if ref['path'].endswith('.jar')};dfu,=[pin(ref)for ref in jars.values()if ref['path'].endswith('datafixerupper-8.0.16.jar')];libraries=next(path for path in dfu.parents if path.name=='libraries');assert libraries.is_relative_to(ROOT/'.boom/cache/server')
    for path in libraries.rglob('*.jar'):jars.setdefault(str(path),artifact(path))
    classpath=';'.join(str(pin(ref))for ref in jars.values());fixture=ROOT/'tests/fixtures/StaticFactoryCohortOracle.java';java=args.jdk/'bin/java.exe';javac=args.jdk/'bin/javac.exe'
    for path in(__file__,fixture,java,javac):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);classes=out/'classes';classes.mkdir();manifest=[]
    for g in records:
        plan=g['contract'];member=plan['implementation_member'];variants=12 if'F'in plan['captures']else 6 if'I'in plan['captures']else 1
        wrong=sum(erased=='Ljava/lang/Object;'and actual!='Ljava/lang/Object;'for erased,actual in zip(plan['sam_arguments'],plan['instantiated_arguments']))
        manifest.append(dict(host=plan['host']['name'],CP=plan['constant'],owner=member['owner'],class_file=str(pin(g['class_file'])),captures=plan['captures'],sam_name=plan['sam_name'],sam_descriptor=plan['sam_descriptor'],sam_arguments=plan['sam_arguments'],instantiated_arguments=plan['instantiated_arguments'],variants=variants,expected_cases=variants+1+wrong,host_sha256=plan['host']['origin']['sha256'],owner_sha256=member['class_sha256']))
    path=out/'factory-plan.json';path.write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf8');outputs=[artifact(path)];commands=[]
    def command(argv,label):
        result=subprocess.run(argv,cwd=out,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf8',errors='replace',timeout=240,creationflags=subprocess.CREATE_NO_WINDOW)
        stdout=out/(label+'.log');stderr=out/(label+'.stderr.log');stdout.write_text(result.stdout,encoding='utf8');stderr.write_text(result.stderr,encoding='utf8');outputs.extend([artifact(stdout),artifact(stderr)]);commands.append(dict(argv=argv,exit_code=result.returncode,stdout=outputs[-2],stderr=outputs[-1]));assert result.returncode==0,(label,result.stdout,result.stderr)
        return result.stdout
    command([str(javac),'-encoding','UTF-8','-cp',classpath,'-d',str(classes),str(fixture)],'compile');outputs +=[artifact(path)for path in classes.rglob('*.class')]
    text=command([str(java),'--add-opens','java.base/java.lang.invoke=ALL-UNNAMED','-cp',str(classes)+';'+classpath,'boom.development.StaticFactoryCohortOracle',str(path)],'factories');result=json.loads(text.strip())
    assert result['verified']and not result['original_business_SAM_targets_executed']and len(result['sites'])==len(manifest)and result['cases']==sum(row['expected_cases']for row in manifest)
    for before,after in zip(manifest,result['sites']):assert(before['host'],before['CP'],before['expected_cases'],before['host_sha256'],before['owner_sha256'])==(after['host'],after['CP'],after['cases'],after['host_sha256'],after['owner_sha256'])
    for ref in inputs:pin(ref)
    for ref in outputs:assert artifact(ref['path'])==ref
    proof=dict(verified=True,cases=result['cases'],sites=result['sites'],inputs=inputs,outputs=outputs,commands=commands,inputs_before_after_equal=True,all_generated_Classes_and_factories_loaded_in_development_JDK=True,all_loaded_original_Class_hashes_checked=True,actual_loader_module_nest_identity_checked=True,nullable_reference_capture_and_exact_int_float_fields=True,only_null_receiver_and_pre_target_wrong_cast_SAM_cases=True,original_business_SAM_targets_executed=False,trusted_lookup_in_development_fixture_only=True,game_accounts_or_sessions_used=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,sites=len(manifest),cases=result['cases'],receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','jdk','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
