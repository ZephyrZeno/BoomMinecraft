"""Check complete virtual data, original callers and explicit pending target Code."""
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
    s=importlib.util.spec_from_file_location('dispatch_data_test_api',ROOT/'scripts/original-dispatch-data-source.py')
    api=importlib.util.module_from_spec(s);s.loader.exec_module(api);inputs={}
    def checked(ref):
        path=api.A.checked(ref);r=artifact(path);inputs[r['path'].casefold()]=r;return path
    def read(ref):return json.loads(checked(ref).read_bytes())
    proof=read(artifact(args.source));current=read(proof['new_source']);delta=proof['source_delta'];data=read(artifact(args.data));ns=read(data['namespace']);prefix=read(ns['base_prefix'])
    for module in(api,api.A,api.B,api.C,api.D):checked(artifact(module.__file__))
    checked(artifact(__file__));rejected=[]
    with api.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=api.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));result=api.project(sources,current,delta)
        assert result['assembly'].encode()==checked(data['assembly']).read_bytes()
        for key in('exports','imports','sites','tables','original_callers','target_Code_selection','unselected_target_UIDs'):
            assert result[key]==data[key]
        for ref in result['inputs']:checked(ref)
        assert not result['receiver_pruning']and not result['writable_data']and not result['Code_emitted']and result['target_machine_qualification_required']
        assert result['unselected_target_UIDs']==[r['UID']for r in result['target_Code_selection']if not r['original_Code_selected']]
        label=result['sites'][0];ident=result['tables'][0]
        def reject(name,operation):
            c=copy.deepcopy(current);d=copy.deepcopy(delta);operation(c,d)
            try:api.project(sources,c,d)
            except ValueError:rejected.append(name);return
            raise AssertionError('Unexpected acceptance: '+name)
        def alter_site(c,d,key,value):
            c['selected_dispatch_sites'][label][key]=value;d['source_map_additions']['selected_dispatch_sites'][label][key]=value
        reject('unchecked_delta',lambda c,d:d.update(verified_unchanged_prefix_and_explicit_additions=False))
        reject('missing_new_site',lambda c,d:d['source_map_additions']['selected_dispatch_sites'].clear())
        def prune(c,d):
            c['selected_dispatch_tables'][ident]['rows']=[];d['source_map_additions']['selected_dispatch_tables'][ident]['rows']=[]
        reject('receiver_pruning',prune)
        reject('changed_original_Class',lambda c,d:alter_site(c,d,'class_sha256','0'*64))
        reject('wrong_original_callers',lambda c,d:alter_site(c,d,'caller_methods',[-1]))
        reject('wrong_symbolic_loader_owner',lambda c,d:alter_site(c,d,'dispatch',dict(c['selected_dispatch_sites'][label]['dispatch'],symbolic_owner=0)))
        reject('wrong_cached_fragment_digest',lambda c,d:d['source_map_additions']['selected_dispatch_data_sha256'].update({next(iter(d['source_map_additions']['selected_dispatch_data_sha256'])):'0'*64}))
        reject('missing_table_fragment',lambda c,d:d['source_map_additions']['selected_dispatch_data_sha256'].pop('boom_batch_vtable'+ident))
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    for ref in inputs.values():assert artifact(ref['path'])==ref
    receipt=dict(verified=True,sites=len(result['sites']),tables=len(result['tables']),pending_target_Code=len(result['unselected_target_UIDs']),
        passed=['complete_original_tables_and_constraints','original_Class_CP_Code_and_loader_ownership','whole_cached_readonly_data','pending_target_Code_separate_from_data'],
        rejected=rejected,inputs=list(inputs.values()),inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(receipt,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,passed=4,rejected=len(rejected))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--data',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    run(p.parse_args())
