"""Independent replay/refusals for new constraints and retained complete tables."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    spec=importlib.util.spec_from_file_location('constraint_source_test_API',ROOT/'scripts/original-dispatch-constraint-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
    inputs=[]
    def pin(ref):
        path=F.F.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    def read(ref):return json.loads(pin(ref).read_bytes())
    source=read(artifact(args.source));data=read(artifact(args.data));current=read(source['new_source']);delta=source['source_delta'];ns=read(data['namespace']);prefix=read(ns['base_prefix']);passed=[];rejected=[]
    for module in(F,F.F,F.H):pin(artifact(module.__file__))
    pin(artifact(__file__))
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    C=F.F.C
    with C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));replay=F.project(sources,current,delta)
        for key,value in replay.items():
            if key=='assembly':assert value.encode()==pin(data['assembly']).read_bytes()
            else:assert data[key]==value,key
        assert not replay['tables']and replay['sites']and replay['retained_complete_tables']and not replay['receiver_pruning']
        passed+=['complete_constraint_data_replay','complete_retained_original_tables_no_pruning']
        table_id=next(iter(replay['retained_complete_tables']));changed=copy.deepcopy(current)
        assert changed['selected_dispatch_tables'][table_id]['rows'];changed['selected_dispatch_tables'][table_id]['rows'].pop()
        reject('pruned_retained_receiver',lambda:F.project(sources,changed,delta))
        changed=copy.deepcopy(current);changed['selected_dispatch_tables'][table_id]['resolved_method']+=1
        reject('changed_retained_declaration',lambda:F.project(sources,changed,delta))
        changed=copy.deepcopy(delta);changed['source_map_additions']['selected_dispatch_tables'][table_id]=current['selected_dispatch_tables'][table_id]
        reject('new_table_in_constraint_only_profile',lambda:F.project(sources,current,changed))
        changed=copy.deepcopy(delta);name=next(iter(changed['source_map_additions']['selected_dispatch_data_sha256']));changed['source_map_additions']['selected_dispatch_data_sha256'][name]='0'*64
        reject('changed_original_data_digest',lambda:F.project(sources,current,changed))
        passed.append('retained_table_and_original_data_refusals')
    for ref in inputs:F.F.A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    value=dict(verified=True,passed=passed,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),rejected=len(rejected),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','data','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
