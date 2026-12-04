"""Check original pending target identities and exact append-only fail-stop Source."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    spec=importlib.util.spec_from_file_location('pending_method_tests',ROOT/'scripts/original-pending-method-source.py')
    F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F);inputs={}
    def checked(ref):
        path=F.A.checked(ref);r=artifact(path);inputs[r['path'].casefold()]=r;return path
    def read(ref):return json.loads(checked(ref).read_bytes())
    proof=read(artifact(args.pending));orig=read(proof['original_Code_Source']);current=read(orig['new_source'])
    dispatch=read(proof['dispatch_Source']);ns=read(proof['namespace']);prefix=read(ns['base_prefix'])
    for module in (F,F.T,F.D,F.A,F.B,F.C):checked(artifact(module.__file__))
    checked(artifact(__file__))
    for path in (F.D.HELPER,*F.D.CONTEXT_HELPERS):checked(artifact(path))
    rejected=[]
    def reject(name,call):
        try:call()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        result=F.qualify(sources,current,orig['source_delta'],dispatch);records=result['rows']
        for ref in result['inputs']:checked(ref)
        assert len(records)==len(dispatch['unselected_target_UIDs'])and not result['original_Code_qualified']and not result['provided_methods_added']
        bad=dict(dispatch,verified=False)
        reject('unverified_dispatch',lambda:F.qualify(sources,current,orig['source_delta'],bad))
        bad=dict(dispatch,unselected_target_UIDs=dispatch['unselected_target_UIDs'][:-1])
        reject('omitted_pending_target',lambda:F.qualify(sources,current,orig['source_delta'],bad))
        bad=dict(current,selected_methods=dict(current['selected_methods']))
        bad['selected_methods'][str(dispatch['unselected_target_UIDs'][0])]={}
        reject('selected_Code_cannot_be_replaced',lambda:F.qualify(sources,bad,orig['source_delta'],dispatch))
        bad=copy.deepcopy(dispatch);bad['assembly']['digest']['sha256']='0'*64
        reject('changed_dispatch_assembly',lambda:F.qualify(sources,current,orig['source_delta'],bad))
    old=checked(proof['original_diagnostic_Source']).read_text(encoding='utf8');projected=F.append(old,records)
    assert projected['assembly'].encode()==checked(proof['assembly']).read_bytes()
    assert projected['rows']==read(proof['rows'])and projected['inverse_edits']==read(proof['inverse'])
    assert projected['new_row_count']-projected['previous_row_count']==len(records)
    assert projected['all_previous_procedures_exact']and projected['whole_Source_inverse']and not projected['provided_methods_added']
    assert not projected['receiver_pruning']and projected['diagnostic_only']and not projected['full_game_ready']
    reject('duplicate_target',lambda:F.append(old,records+records[:1]))
    reject('noncanonical_original_order',lambda:F.append(old,list(reversed(records))))
    bad=copy.deepcopy(records);bad[0]['symbol']='boom_m99999999'
    reject('wrong_original_method_symbol',lambda:F.append(old,bad))
    bad=copy.deepcopy(records);bad[0]['kind']='method'
    reject('nonpending_method_kind',lambda:F.append(old,bad))
    marker='boom_diagnostic_pool DWORD 044535450h,1,0,'+str(projected['previous_row_count'])+'\n'
    assert old.count(marker)==1
    reject('shortened_global_row_count',lambda:F.append(old.replace(marker,marker.replace(str(projected['previous_row_count']),str(projected['previous_row_count']-1)),1),records))
    marker=' cmp DWORD PTR [rbx],0B001h\n';assert old.count(marker)==1
    reject('changed_existing_helper',lambda:F.append(old.replace(marker,' cmp DWORD PTR [rbx],0B002h\n',1),records))
    for ref in inputs.values():assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,pending_targets=len(records),previous_row_count=projected['previous_row_count'],new_row_count=projected['new_row_count'],
        passed=['whole_original_dispatch_and_cached_Code_identity','complete_pending_target_inventory','exact_canonical_fail_stop_Source',
            'whole_old_Source_inverse_and_procedure_preservation','no_Java_implementation_or_success_claim'],rejected=rejected,
        inputs=list(inputs.values()),inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(receipt,indent=2),encoding='utf8')
    print(json.dumps(dict(verified=True,passed=len(receipt['passed']),rejected=len(rejected),pending=len(records))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--pending',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
