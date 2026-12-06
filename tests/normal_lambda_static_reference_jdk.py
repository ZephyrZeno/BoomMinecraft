"""Original Java target/hidden Class comparison for arbitrary-arity reference cohorts."""
from pathlib import Path
import argparse,hashlib,json,subprocess

ROOT=Path(__file__).resolve().parents[1]
FUNCTIONS={'Ljava/util/function/Function;','Ljava/util/function/BiFunction;','Ljava/util/function/IntFunction;','Ljava/util/function/ToIntFunction;'}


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
    jars={ref['path']:ref for ref in source['inputs']if ref['path'].endswith('.jar')};dfu,=[pin(ref)for ref in jars.values()if ref['path'].endswith('datafixerupper-8.0.16.jar')]
    libraries=next(path for path in dfu.parents if path.name=='libraries');assert libraries.is_relative_to(ROOT/'.boom/cache/server')
    for path in libraries.rglob('*.jar'):jars.setdefault(str(path),artifact(path))
    classpath=';'.join(str(pin(ref))for ref in jars.values());fixture=ROOT/'tests/fixtures/StaticReferenceCohortOracle.java'
    java=args.jdk/'bin/java.exe';javac=args.jdk/'bin/javac.exe'
    for path in(__file__,fixture,java,javac):pin(artifact(path))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);classes=out/'classes';classes.mkdir();manifest=[]
    for g in records:
        p=g['contract'];args_types=p['instantiated_arguments'];arity=len(args_types);variants=6 if 'I'in p['captures']else 1
        modes=['value','null','throw']if any(t in FUNCTIONS for t in p['captures'])else['value','null']if any(t.startswith(('L','['))for t in p['captures'])else['value']
        cases=[[]]if arity==0 else[['valid']*arity,['alternate']*arity,['null']*arity]
        if arity:
            for i,descriptor in enumerate(args_types):
                if descriptor!='Ljava/lang/Object;':one=['valid']*arity;one[i]='wrong';cases.append(one)
            if arity>1:
                for i in range(arity):one=['valid']*arity;one[i]='null';cases.append(one)
        member=p['implementation_member'];manifest.append(dict(CP=p['constant'],host=p['host']['name'],owner=member['owner'],implementation_name=member['name'],implementation_descriptor=member['descriptor'],sam_name=p['sam_name'],sam_descriptor=p['sam_descriptor'],instantiated_descriptor=p['instantiated_descriptor'],class_file=str(pin(g['class_file'])),capture_variants=variants,capture_modes=modes,argument_cases=cases,expected_cases=variants*len(modes)*len(cases),expected_host_sha256=p['host']['origin']['sha256'],expected_owner_sha256=member['class_sha256']))
    manifest_path=out/'reference-plan.json';manifest_path.write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf8');outputs=[artifact(manifest_path)];commands=[]
    def command(argv,label):
        result=subprocess.run(argv,cwd=out,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace',timeout=120,creationflags=subprocess.CREATE_NO_WINDOW)
        path=out/(label+'.log');path.write_text(result.stdout,encoding='utf8');outputs.append(artifact(path));commands.append(dict(argv=argv,exit_code=result.returncode,log=outputs[-1]));assert result.returncode==0,(label,result.stdout)
        return result.stdout
    command([str(javac),'-encoding','UTF-8','-cp',classpath,'-d',str(classes),str(fixture)],'compile');outputs +=[artifact(path)for path in classes.rglob('*.class')]
    result=json.loads(command([str(java),'-cp',str(classes)+';'+classpath,'boom.development.StaticReferenceCohortOracle',str(manifest_path)],'reference').strip())
    assert result['verified']and len(result['sites'])==len(manifest)and result['cases']==sum(row['expected_cases']for row in manifest)
    for expected,actual in zip(manifest,result['sites']):assert(actual['CP'],actual['cases'],actual['host_sha256'],actual['owner_sha256'])==(expected['CP'],expected['expected_cases'],expected['expected_host_sha256'],expected['expected_owner_sha256'])and actual['successful_observations']>0
    for ref in inputs:pin(ref)
    for ref in outputs:assert artifact(ref['path'])==ref
    proof=dict(verified=True,cases=result['cases'],sites=result['sites'],inputs=inputs,outputs=outputs,commands=commands,inputs_before_after_equal=True,original_static_targets_executed_in_development_JDK=True,all_original_loaded_Class_hashes_checked=True,nullable_and_wrong_cast_cases=True,mutable_inputs_recreated_for_each_comparison=True,one_controlled_original_interface_input_peer=True,game_accounts_or_sessions_used=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=result['cases'],sites=len(manifest),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output','jdk'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
