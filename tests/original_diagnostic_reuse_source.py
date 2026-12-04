"""Check source-identical fail-stop reuse and full pending-cohort accounting."""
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
    spec=importlib.util.spec_from_file_location('diagnostic_reuse_tests',ROOT/'scripts/original-diagnostic-reuse-source.py')
    R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R);inputs={}
    def checked(ref):
        path=R.M.A.checked(ref);r=artifact(path);inputs[r['path'].casefold()]=r;return path
    def read(ref):return json.loads(checked(ref).read_bytes())
    proof=read(artifact(args.source));previous=checked(proof['previous_Source']).read_text(encoding='utf8');records=proof['qualified_pending_rows']
    for module in (R,R.M,R.D,R.B):checked(artifact(module.__file__))
    checked(artifact(__file__));result=R.split(previous,records)
    for key in ('new_records','retained_entries'):assert result[key]==proof[key]
    assert not result['existing_procedures_modified']and not result['provided_methods_added']and not result['receiver_pruning']
    rejected=[]
    def reject(name,call):
        try:call()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    reject('duplicate_original_target',lambda:R.split(previous,records+records[:1]))
    reject('noncanonical_original_order',lambda:R.split(previous,list(reversed(records))))
    bad=copy.deepcopy(records[:1]);bad[0]['kind']='method'
    reject('nonpending_original_kind',lambda:R.split(previous,bad))
    # A complete canonical Source-only fixture also exercises reuse when this
    # particular input cohort contains no previously emitted diagnostic.
    first=copy.deepcopy(records[0]);first['id']=1;fixture=R.D.body([first],context_rows=True)
    one=R.split(fixture,[first]);assert not one['new_records']and len(one['retained_entries'])==1
    assert one['retained_entries'][0]['original_Class_SHA256']==first['source_sha256']
    assert one['retained_entries'][0]['original_Code_SHA256']==first['method']['code_sha256']
    for name,key in [('wrong_original_Class','source_sha256'),('wrong_original_Code','code_sha256')]:
        bad=copy.deepcopy(first)
        if key=='code_sha256':bad['method'][key]='0'*64
        else:bad[key]='0'*64
        reject(name,lambda bad=bad:R.split(fixture,[bad]))
    symbol=first['symbol'];stop=' lea rdx,boom_diagnostic_row1\n lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n'
    assert fixture.count(stop)==1
    reject('changed_existing_control_flow',lambda:R.split(fixture.replace(stop,stop.replace('jmp boom_diagnostic_stop_context','jmp boom_diagnostic_stop'),1),[first]))
    marker='boom_diagnostic_row1 DWORD 1,1,'+str(first['class_id'])+','+str(first['method']['id'])+',0,0\n';assert fixture.count(marker)==1
    reject('changed_existing_row_identity',lambda:R.split(fixture.replace(marker,marker.replace(',1,',',4,',1).replace(str(first['method']['id']),str(first['method']['id']+1)),1),[first]))
    empty=R.D.body([],context_rows=True)+'PUBLIC '+symbol+'\n'
    reject('nonprocedure_target_owner',lambda:R.split(empty,[first]))
    for ref in inputs.values():assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    value=dict(verified=True,qualified_targets=len(records),new_targets=len(result['new_records']),retained_targets=len(result['retained_entries']),
        passed=['complete_qualified_pending_inventory','exact_existing_Class_Code_row_and_helper_target','no_existing_procedure_or_implementation_changed',
            'canonical_reuse_fixture_without_native_execution'],rejected=rejected,inputs=list(inputs.values()),inputs_before_after_equal=True,
        Native_or_JVM_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(value,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,passed=4,rejected=len(rejected))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
