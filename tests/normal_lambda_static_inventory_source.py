"""Check the broad protocol inventory and preserve frozen Lambda contracts."""
from pathlib import Path
import argparse,copy,importlib.util,json,types

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
N=load('static_inventory_test_profile',ROOT/'scripts/normal-lambda-static-inventory-source.py')
A=load('static_inventory_test_IO',ROOT/'scripts/original-source-delta.py')
artifact=N.C.S.artifact


def run(args):
    inputs=[]
    def pin(ref):
        path=A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    ref=artifact(args.discovery);discovery=json.loads(pin(ref).read_bytes());nsref=artifact(args.namespace);ns=json.loads(pin(nsref).read_bytes());prefix=json.loads(pin(ns['base_prefix']).read_bytes());assert discovery['verified']and not discovery['next_namespace_reserved']
    for value in discovery['inputs']:pin(value)
    passed=[];rejected=[];protocols={};three_argument_other=[]
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected protocol acceptance: '+name)
    with N.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=N.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        for contract in discovery['contracts']:
            host=sources.classes[contract['host']['class_id']];cp=contract['constant']
            assert N.site(sources,host,cp)==N.F.site(sources,host,cp)==contract
            assert N.instructions(contract)==N.F.X.occurrences(sources,host,cp)
        passed.append('every_qualified_contract_and_original_occurrence_equal_to_frozen_Source')
        for row in discovery['refused_sites']:
            if row['reason']!='exact_standard_metafactory_required':continue
            host=sources.classes[row['class_id']];raw=sources.raw(host);cp=row['CP'];site=raw.symbol(cp)['InvokeDynamic'];key=(site['bootstrap']['owner'],site['bootstrap']['name']);protocols[str(key)]=protocols.get(str(key),0)+1
            bootstrap,_=raw.cp[cp][1];_,arguments=raw.bootstraps[bootstrap]
            reject('original_non_Lambda_'+str((row['class_id'],cp)),lambda host=host,cp=cp:N.site(sources,host,cp))
            if len(arguments)==3:three_argument_other.append(dict(class_id=row['class_id'],CP=cp,bootstrap=site['bootstrap'],argument_tags=[raw.cp[index][0]for index in arguments]))
        assert three_argument_other and any(row['bootstrap']['owner']=='java/lang/runtime/ObjectMethods'for row in three_argument_other)
        passed.append('original_three_constant_record_and_other_bootstraps_deferred_before_handle_unpacking')
        observed=discovery['actual_observed_factory'];host=sources.classes[observed['host']['class_id']];cp=observed['constant'];raw=sources.raw(host);bootstrap,_=raw.cp[cp][1];handle,arguments=raw.bootstraps[bootstrap]
        for index in(0,-1,len(raw.cp),True):reject('bad_CP_coordinate_'+str(index),lambda index=index:N.site(sources,host,index))
        other=next(index for index,row in enumerate(raw.cp)if row is not None and row[0]!=18 and index>0)
        reject('non_InvokeDynamic_constant',lambda:N.site(sources,host,other))
        for index in range(3):
            changed=copy.copy(raw);changed.bootstraps=list(raw.bootstraps);wrong=list(arguments);wrong[index]=other;changed.bootstraps[bootstrap]=(handle,wrong);fake=types.SimpleNamespace(raw=lambda host,changed=changed:changed)
            reject('wrong_metafactory_argument_tag_'+str(index),lambda fake=fake:N.site(fake,host,cp))
        changed=copy.copy(raw);changed.bootstraps=list(raw.bootstraps);changed.bootstraps[bootstrap]=(other,arguments);fake=types.SimpleNamespace(raw=lambda host:changed)
        reject('bootstrap_not_MethodHandle',lambda:N.site(fake,host,cp))
        passed.append('CP_coordinates_and_MethodType_Handle_MethodType_shape_refusals')
        for cid in sorted(sources.parsed):
            _,backing=A.original_class(sources.summary,sources.classes[cid])
            for value in backing:pin(value)
    for path in(__file__,N.__file__,N.F.__file__,N.C.__file__,A.__file__):pin(artifact(path))
    for value in inputs:A.checked(value)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,passed=passed,rejected=rejected,contracts=len(discovery['contracts']),non_Lambda_protocols=protocols,actual_three_argument_non_Lambda_sites=three_argument_other,discovery=ref,namespace=nsref,inputs=inputs,inputs_before_after_equal=True,old_contracts_and_rule_names_unchanged=True,identities_reserved=False,Source_only=True,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),contracts=proof['contracts'],receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('discovery','namespace','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
