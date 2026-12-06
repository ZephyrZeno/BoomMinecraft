"""Check original instance contracts, Class states and generated mirror identity."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('instance_cohort_source_test',ROOT/'scripts/normal-lambda-instance-cohort-runtime-source.py')
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
F=R.F;A=R.MIRROR.A


def run(args):
    inputs={}
    def pin(ref):
        key=json.dumps(ref,sort_keys=True)
        if key not in inputs:A.checked(ref);inputs[key]=ref
        return Path(ref['path'])
    phase_ref=A.artifact(args.records);phase=json.loads(pin(phase_ref).read_bytes())
    ns=json.loads(pin(phase['namespace']).read_bytes());old=json.loads(pin(phase['old_namespace']).read_bytes())
    prefix=json.loads(pin(ns['base_prefix']).read_bytes());selection=json.loads(pin(phase['new_original_Source']).read_bytes())
    records=ns['new_normal_additions'];assert phase['verified']and records
    for ref in phase['inputs']:pin(ref)
    rejected=[];clinit=[];normal=[];named=[]
    def reject(label,action):
        try:action()
        except (ValueError,AssertionError):rejected.append(label);return
        raise AssertionError('Accepted '+label)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        authority=sources.summary['class_literals']['index'];pin(authority)
        cid,uid,fid=(old[k]for k in('type_capacity','method_capacity','field_capacity'));field_starts={}
        for g in records:
            field_starts[g['type_id']]=fid
            p=g['contract'];F.verify_contract(sources,p);blob=pin(g['class_file']).read_bytes()
            assert F.generated_class(p)==blob and R.ASM.domain(p)
            R.V.semantics(blob,p,g);R.normal_record(g,blob,cid,uid,fid,mirror_authority=authority)
            callers=F.selected_callers(sources,p,selection)
            for caller in callers:
                (clinit if caller.get('normal_entry_not_required')else normal).append((g,caller))
            if R.PROVENANCE in g:named.append(g)
            cid+=1;uid+=3;fid+=len(g['layout']['fields'])
        assert (cid,uid,fid)==tuple(ns[k]for k in('type_capacity','method_capacity','field_capacity'))
        assert clinit and normal and named
        # The frozen public-instance writer still emits the same contracts/Classes.
        legacy=0
        for g in old['all_normal_additions']:
            p=g.get('contract',{})
            if p.get('implementation',{}).get('reference_kind')not in (5,9)or not R.ASM.domain(p):continue
            if not p['implementation_member']['access']&1:continue
            assert F.site(sources,sources.classes[p['host']['class_id']],p['constant'])==p
            assert F.generated_class(p)==pin(g['class_file']).read_bytes();legacy+=1
        assert legacy
        sample=next(g for g in records if g['layout']['fields'])
        for label,mutate in [
            ('original target UID changed',lambda p:p['implementation_member'].update(method=0)),
            ('original Code changed',lambda p:p['implementation_member'].update(code_sha256='0'*64)),
            ('original caller PC changed',lambda p:p['source_instruction'].update(pc=999999)),
            ('reference kind relabelled',lambda p:p['implementation'].update(reference_kind=6)),
            ('source rule relabelled',lambda p:p.update(rule='invented')),
        ]:
            bad=copy.deepcopy(sample['contract']);mutate(bad);reject(label,lambda bad=bad:F.verify_contract(sources,bad))
        g,caller=clinit[0];host=g['contract']['host']['class_id'];body='boom_m'+str(caller['source_instruction']['method'])+'_body'
        for label,mutate in [
            ('initializer state omitted',lambda q:q.update(selected_classes=[r for r in q['selected_classes']if r['class_id']!=host])),
            ('initializer body omitted',lambda q:q['selected_function_sha256'].pop(body)),
            ('initializer UID changed',lambda q:next(r for r in q['selected_classes']if r['class_id']==host)['initializer'].update(method=0)),
            ('initializer not emitted',lambda q:next(r for r in q['selected_classes']if r['class_id']==host)['initializer'].update(assembly_emitted=False)),
            ('initializer Class changed',lambda q:next(r for r in q['selected_classes']if r['class_id']==host).update(source_sha256='0'*64)),
            ('initializer diagnostic substituted',lambda q:next(r for r in q['selected_classes']if r['class_id']==host).update(diagnostic='unavailable')),
        ]:
            bad=copy.deepcopy(selection);mutate(bad);reject(label,lambda bad=bad:F.selected_callers(sources,g['contract'],bad))
        g,caller=normal[0];bad=copy.deepcopy(selection);bad['selected_function_sha256'].pop('boom_m'+str(caller['source_instruction']['method']))
        reject('ordinary caller normal entry omitted',lambda:F.selected_callers(sources,g['contract'],bad))
        g=named[0];blob=pin(g['class_file']).read_bytes();first_field=field_starts[g['type_id']]
        def validate(bad,auth=authority):
            R.normal_record(bad,blob,g['type_id'],g['methods'][0]['id'],first_field,mirror_authority=auth)
        for label,mutate in [
            ('named module mirror relabelled',lambda q:q['class_mirror'].update(module=0)),
            ('named module proof removed',lambda q:q.pop(R.PROVENANCE)),
            ('named module original host changed',lambda q:q[R.PROVENANCE].update(host_type_id=0)),
        ]:
            bad=copy.deepcopy(g);mutate(bad);reject(label,lambda bad=bad:validate(bad))
        reject('named module authority omitted',lambda:validate(g,None))
        for constant in (0,-1,True,len(sources.raw(sources.classes[sample['contract']['host']['class_id']]).cp)):
            reject('invalid CP '+str(constant),lambda constant=constant:F.site(sources,sources.classes[sample['contract']['host']['class_id']],constant))
    for path in (__file__,R.__file__,F.__file__,R.ASM.__file__,R.MIRROR.__file__,A.__file__):pin(A.artifact(path))
    for ref in inputs.values():A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    result=dict(verified=True,records=phase_ref,sites=len(records),legacy_records=legacy,original_clinit_occurrences=len(clinit),original_clinit_methods=len({c['source_instruction']['method']for _,c in clinit}),ordinary_occurrences=len(normal),named_bootstrap_records=len(named),rejected=rejected,inputs=list(inputs.values()),inputs_before_after_equal=True,Source_only=True,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,sites=len(records),clinit_occurrences=len(clinit),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('records','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
