"""Check original public-module contracts, actual casts and the frozen prefix."""
from pathlib import Path
import argparse,copy,importlib.util,json,hashlib

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

F=load('module_cohort_test_Source',ROOT/'scripts/normal-lambda-static-module-cohort-source.py')
R=load('module_cohort_test_runtime',ROOT/'scripts/normal-lambda-static-module-cohort-runtime-source.py')
A=load('module_cohort_test_original_IO',ROOT/'scripts/original-source-delta.py')


def run(args):
    inputs=[];seen=set()
    def pin(ref):
        key=json.dumps(ref,sort_keys=True)
        if key not in seen:A.checked(ref);inputs.append(ref);seen.add(key)
        return Path(ref['path'])
    dr=A.artifact(args.discovery);discovery=json.loads(pin(dr).read_bytes());nr=A.artifact(args.namespace);ns=json.loads(pin(nr).read_bytes());prefix=json.loads(pin(ns['base_prefix']).read_bytes())
    pr=A.artifact(args.prior_source);prior=json.loads(pin(pr).read_bytes());oldns=json.loads(pin(prior['namespace']).read_bytes())
    assert discovery['verified']and not discovery['next_namespace_reserved']and prior['namespace']==nr
    passed=[];rejected=[];facts=[]
    def reject(label,action):
        try:action()
        except ValueError:rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        for p in discovery['contracts']:
            host=sources.classes[p['host']['class_id']];actual=F.site(sources,host,p['constant'])
            assert actual==p and F.domain(p)and F.instructions(p)==F.F.X.occurrences(sources,host,p['constant'])
            blob=F.generated_class(p);class_proof=R.semantics(blob,p)
            if F.module_domain(p):
                assert p['host']['origin']['source_id']!=p['implementation_member']['source_id']
                assert p['implementation_member']['access']&9==9 and p['ordinary_target']['CallerSensitive']is False and p['ordinary_target']['signature_polymorphic']is False
                assert all(sources.assignable(p['host']['origin']['loader'],left,right)for left,right in zip(p['instantiated_arguments'],p['implementation_arguments'][len(p['captures']):]))
            facts.append(dict(host=host['id'],CP=p['constant'],rule=p['rule'],Class_SHA256=hashlib.sha256(blob).hexdigest(),independent_Class=class_proof,reference_module=F.module_domain(p)))
        passed.append('all original contracts, access/module/loader boundaries and complete CP occurrences')
        passed.append('all actual generated argument and result casts independently decoded')
        for g in oldns['new_normal_additions']:
            p=g['contract'];assert F.site(sources,sources.classes[p['host']['class_id']],p['constant'])==F.F.site(sources,sources.classes[p['host']['class_id']],p['constant'])==p
            assert F.generated_class(p)==pin(g['class_file']).read_bytes()
        passed.append('all871 frozen prior contracts, rules and Class bytes unchanged')
        p=discovery['actual_observed_factory'];assert F.module_domain(p)and p['host']['class_id']==49627 and p['constant']==274
        assert p==F.M.site(sources,sources.classes[49627],274)and F.generated_class(p)==F.M.generated_class(p)
        assert p['instantiated_arguments']==['Ljava/util/List;']and p['implementation_arguments']==['Ljava/lang/Iterable;']and p['implementation_result']=='Ljava/util/HashSet;'and p['instantiated_result']=='Ljava/util/Set;'
        passed.append('actual stopped List/Iterable and HashSet/Set contract retains its original rule')
        for label,mutate in[
            ('target UID',lambda q:q['implementation_member'].update(method=1)),
            ('target Code',lambda q:q['implementation_member'].update(code_sha256='0'*64)),
            ('module read/export proof',lambda q:q['module_access'].update(mode='invented')),
            ('loader constraint identity',lambda q:q['reference_loader_constraints'][0].update(declaring_loader_type_id=1)),
            ('original caller PC',lambda q:q['source_instruction'].update(pc=0)),
            ('instance handle relabel',lambda q:q['implementation'].update(reference_kind=5)),
            ('source rule relabel',lambda q:q.update(rule=F.C.RULE)),
            ('CallerSensitive target',lambda q:q['ordinary_target'].update(CallerSensitive=True)),
            ('signature-polymorphic target',lambda q:q['ordinary_target'].update(signature_polymorphic=True)),
            ('primitive result expansion',lambda q:q.update(implementation_result='I')),
        ]:
            q=copy.deepcopy(p);mutate(q);reject(label,lambda q=q:F.verify_contract(sources,q))
        assignable=sources.assignable
        sources.assignable=lambda loader,left,right:False if(left,right)==('Ljava/util/List;','Ljava/lang/Iterable;')else assignable(loader,left,right)
        try:reject('argument widening must be source-proved',lambda:F.site(sources,sources.classes[49627],274))
        finally:sources.assignable=assignable
        blob=F.generated_class(p)
        for label,before,after in [('changed original invocation',b'newHashSet',b'newHashSef'),('changed result checkcast',b'java/util/Set',b'java/util/Map')]:
            assert blob.count(before)==1;changed=blob.replace(before,after);reject(label,lambda changed=changed:R.semantics(changed,p))
        for cp in(0,-1,True,len(sources.raw(sources.classes[49627]).cp)):
            reject('invalid original CP '+str(cp),lambda cp=cp:F.site(sources,sources.classes[49627],cp))
        shared=[p for p in discovery['contracts']if p['rule']==F.SHARED_RULE]
        for p in shared:
            q=copy.deepcopy(p);q['source_instructions']=q['source_instructions'][:-1];reject('truncated shared CP '+str((p['host']['class_id'],p['constant'])),lambda q=q:F.verify_contract(sources,q))
        passed.append('guarded refusals retain access, type, Code, Class and shared-site boundaries')
        for cid in sorted(sources.parsed):
            _,backing=A.original_class(sources.summary,sources.classes[cid])
            for ref in backing:pin(ref)
    for path in(__file__,F.__file__,F.M.__file__,F.F.__file__,F.C.__file__,R.__file__,R.MIRROR.__file__,A.__file__):pin(A.artifact(path))
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    result=dict(verified=True,passed=passed,rejected=rejected,contracts=len(facts),module_contracts=sum(r['reference_module']for r in facts),shared_module_contracts=len(shared),legacy_records=len(oldns['new_normal_additions']),facts=facts,
        discovery=dr,namespace=nr,prior_source=pr,inputs=inputs,inputs_before_after_equal=True,Source_only=True,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),contracts=len(facts),module_contracts=result['module_contracts'],shared=len(shared),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('discovery','namespace','prior-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
