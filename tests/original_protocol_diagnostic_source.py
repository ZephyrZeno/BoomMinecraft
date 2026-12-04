"""Check original protocol bindings and exact mixed diagnostic append Source."""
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
    spec=importlib.util.spec_from_file_location('original_protocol_tests',ROOT/'scripts/original-protocol-diagnostic-source.py')
    F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F);inputs={}
    def checked(ref):
        path=F.A.checked(ref);normalized=artifact(path);inputs[normalized['path'].casefold()]=normalized;return path
    def read(ref):return json.loads(checked(ref).read_bytes())
    proof=read(artifact(args.source));original=read(proof['original_Source']);current=read(original['new_source']);frontiers=read(proof['frontiers'])['rows']
    ns=read(proof['namespace']);prefix=read(ns['base_prefix']);delta=original['source_delta'];rejected=[]
    for module in (F,F.M,F.A,F.B,F.C,F.D,F.M.T):checked(artifact(module.__file__))
    checked(artifact(__file__))
    for helper in (F.D.HELPER,*F.D.CONTEXT_HELPERS):checked(artifact(helper))
    def reject(name,call):
        try:call()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));result=F.qualify(sources,current,delta,frontiers)
        assert result['original_sites']==proof['qualified_protocol_sites']and not result['provided_methods_added']and result['diagnostic_only']
        for ref in result['inputs']:checked(ref)
        bad=dict(delta,verified_unchanged_prefix_and_explicit_additions=False)
        reject('unchecked_delta',lambda:F.qualify(sources,current,bad,frontiers))
        reject('omitted_original_protocol',lambda:F.qualify(sources,current,delta,frontiers[:-1]))
        def changed(key,value,binding=False):
            rows=copy.deepcopy(frontiers)
            if binding:rows[0]['binding'][key]=value
            else:rows[0][key]=value
            return rows
        reject('nonprotocol_frontier',lambda:F.qualify(sources,current,delta,changed('kind','unselected_method')))
        reject('wrong_original_Class',lambda:F.qualify(sources,current,delta,changed('source_sha256','0'*64)))
        reject('wrong_call_descriptor',lambda:F.qualify(sources,current,delta,changed('descriptor','()V',True)))
        reject('wrong_original_bootstrap',lambda:F.qualify(sources,current,delta,changed('protocol','unqualified.bootstrap()V',True)))
        reject('implemented_binding_not_a_missing_protocol',lambda:F.qualify(sources,current,delta,changed('implemented',True,True)))
        uid=str(frontiers[0]['binding']['caller_method']);bad=dict(current,selected_methods=dict(current['selected_methods']));bad['selected_methods'][uid]=dict(current['selected_methods'][uid],code_sha256='0'*64)
        reject('changed_selected_caller_Code',lambda:F.qualify(sources,bad,delta,frontiers))
    before=checked(proof['previous']['assembly']).read_text(encoding='utf8');retained=before
    for row in proof['retired']:
        assert retained.count(row['old_Source'])==1;retained=retained.replace(row['old_Source'],'',1)
    rows=F.D.rows([{k:v for k,v in row.items()if k not in ('id','category')}for row in result['rows']+proof['qualified_pending_methods']])
    projected=F.append(retained,rows)
    assert projected['assembly'].encode()==checked(proof['assembly']).read_bytes()
    assert projected['rows']==read(proof['rows'])and projected['inverse_edits']==read(proof['append_inverse'])
    assert projected['all_previous_procedures_exact']and projected['whole_Source_inverse']and projected['diagnostic_only']
    assert not projected['receiver_pruning']and not projected['catchable_Java_exception_added']and not projected['full_game_ready']
    reject('duplicate_new_entry',lambda:F.append(retained,rows+rows[:1]))
    reject('noncanonical_record_order',lambda:F.append(retained,list(reversed(rows))))
    bad=copy.deepcopy(rows);bad[0]['category']=4
    reject('wrong_diagnostic_category',lambda:F.append(retained,bad))
    marker='boom_diagnostic_pool DWORD 044535450h,1,0,'+str(projected['previous_row_count'])+'\n';assert retained.count(marker)==1
    reject('incomplete_old_row_count',lambda:F.append(retained.replace(marker,marker.replace(str(projected['previous_row_count']),str(projected['previous_row_count']-1)),1),rows))
    marker=' cmp DWORD PTR [rbx],0B001h\n';assert retained.count(marker)==1
    reject('changed_retained_helper',lambda:F.append(retained.replace(marker,' cmp DWORD PTR [rbx],0B002h\n',1),rows))
    for ref in inputs.values():assert artifact(ref['path'])==ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    value=dict(verified=True,protocol_sites=len(result['rows']),unselected_method_sites=len(proof['qualified_pending_methods']),retired_entries=len(proof['retired']),
        passed=['original_Class_CP_and_cached_binding','selected_caller_Code_and_bootstrap','canonical_mixed_fail_stop_rows',
            'whole_retained_Source_inverse_and_procedures','missing_Code_never_supplied_as_success'],rejected=rejected,
        inputs=list(inputs.values()),inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(value,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,passed=5,rejected=len(rejected))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
