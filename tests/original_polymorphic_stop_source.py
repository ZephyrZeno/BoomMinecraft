"""Check real unsupported polymorphic operands and diagnostic-only ASM appends."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('polymorphic_stop_test_API',ROOT/'scripts/original-polymorphic-stop-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)


def run(args):
    A=F.A;source_ref=A.artifact(args.original);source=json.loads(A.checked(source_ref).read_bytes());current=json.loads(A.checked(source['new_source']).read_bytes())
    part_ref=A.artifact(args.frontiers);part=json.loads(A.checked(part_ref).read_bytes());rows=[r for r in part['rows']if r['kind']=='signature_polymorphic_native'];assert rows
    ns_ref=A.artifact(args.namespace);ns=json.loads(A.checked(ns_ref).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes())
    owner_ref=A.artifact(args.diagnostics_owner);owner=json.loads(A.checked(owner_ref).read_bytes());previous=owner['assembly'];text=A.checked(previous).read_text(encoding='utf8');rejected=[]
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));qualified=F.qualify(sources,current,source['source_delta'],rows)
        assert qualified['provided_methods_added']==qualified['native_implementations_added']==0 and not qualified['caller_selection_changed']
        assert all(not f['implementation_supplied']for f in qualified['original_sites'])
        def reject(label,action):
            try:action()
            except(ValueError,AssertionError):rejected.append(label);return
            raise AssertionError('Accepted '+label)
        for label,mutate in [
            ('host digest changed',lambda q:q[0].update(source_sha256='0'*64)),
            ('invented implementation',lambda q:q[0]['binding'].update(implemented=True)),
            ('wrong invoke opcode',lambda q:q[0]['binding'].update(opcode=184)),
            ('native UID changed',lambda q:q[0]['binding'].update(resolved_method=1)),
            ('call descriptor changed',lambda q:q[0]['binding'].update(descriptor='()V')),
            ('caller UID changed',lambda q:q[0]['binding'].update(caller_method=1)),
            ('duplicate call identity',lambda q:q.append(copy.deepcopy(q[0]))),
        ]:
            bad=copy.deepcopy(rows);mutate(bad);reject(label,lambda bad=bad:F.qualify(sources,current,source['source_delta'],bad))
        bad_current=dict(current,selected_methods=dict(current['selected_methods']));bad_current['selected_methods'][str(rows[0]['binding']['caller_method'])]={}
        reject('selected caller Code replaced',lambda:F.qualify(sources,bad_current,source['source_delta'],rows))
        projected=F.append(text,qualified['rows'],qualified);assert projected['all_previous_procedures_exact']and projected['whole_Source_inverse']and projected['provided_methods_added']==0
        restored=projected['assembly']
        for edit in reversed(projected['inverse_edits']):assert restored.count(edit['after'])==1;restored=restored.replace(edit['after'],edit['before'],1)
        assert restored==text
        reject('duplicate physical stop',lambda:F.append(projected['assembly'],qualified['rows'],qualified))
        bad=copy.deepcopy(qualified);bad['native_implementations_added']=1;reject('claimed native implementation',lambda:F.append(text,qualified['rows'],bad))
        bad=copy.deepcopy(qualified['rows']);bad[0]['category']=4;reject('diagnostic category changed',lambda:F.append(text,bad,qualified))
    inputs=[source_ref,source['new_source'],part_ref,ns_ref,owner_ref,previous,A.artifact(__file__),*qualified['inputs']]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    result=dict(verified=True,original_Source=source_ref,namespace=ns_ref,frontiers=part_ref,qualification=qualified,appender_inverse=F.APPEND_INVERSE,rejected=rejected,projected_SHA256=hashlib.sha256(projected['assembly'].encode()).hexdigest(),previous_PROCs_exact=True,inputs=inputs,inputs_before_after_equal=True,native_implementations_added=0,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,sites=len(rows),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('original','frontiers','namespace','diagnostics-owner','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
