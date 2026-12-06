"""Check all original protocol preflight frontiers without selecting their callers."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('preflight_protocol_test_API',ROOT/'scripts/original-preflight-protocol-diagnostic-source.py')
Q=importlib.util.module_from_spec(spec);spec.loader.exec_module(Q)


def run(args):
    A=Q.F.A;source_ref=A.artifact(args.original);source=json.loads(A.checked(source_ref).read_bytes());current=json.loads(A.checked(source['new_source']).read_bytes())
    partition_ref=A.artifact(args.frontiers);partition=json.loads(A.checked(partition_ref).read_bytes());rows=[r for r in partition['rows']if r['kind']=='invokedynamic']
    delta=dict(source['source_delta'],new_diagnostic_symbols=sorted(r['symbol']for r in rows));ns_ref=A.artifact(args.namespace);ns=json.loads(A.checked(ns_ref).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes())
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);rejected=[]
    with Q.F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=Q.F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));qualified=Q.qualify(sources,current,delta,rows)
        assert qualified['provided_methods_added']==0 and not qualified['caller_selection_changed']and qualified['cached_preflight_only_callers']
        assert qualified['rows']==Q.F.D.rows(rows)and len(qualified['original_sites'])==len(rows)
        # Reuse the first complete original record for refusals; no test replaces
        # Class bytes, cached bindings or the original whole-inventory proof.
        record=rows[0];small_delta=dict(delta,new_diagnostic_symbols=[record['symbol']])
        def reject(label,mutate,selection=None):
            trial=copy.deepcopy(record);mutate(trial)
            try:Q.qualify(sources,current if selection is None else selection,small_delta,[trial])
            except ValueError:rejected.append(label)
            else:raise AssertionError('Accepted '+label)
        reject('changed protocol digest',lambda r:r.update(source_sha256='0'*64))
        reject('changed protocol symbol',lambda r:r.update(symbol='boom_batch_call_1_1_186'))
        reject('claimed implementation',lambda r:r['binding'].update(implemented=True))
        reject('wrong opcode',lambda r:r['binding'].update(opcode=184))
        reject('wrong caller identity',lambda r:r['binding'].update(caller_class=1))
        selected=dict(current,selected_methods=dict(current['selected_methods']));selected['selected_methods'][str(record['binding']['caller_method'])]={}
        reject('changed selected caller Code',lambda r:None,selected)
    inputs=[source_ref,source['new_source'],partition_ref,ns_ref,ns['base_prefix'],A.artifact(__file__),*qualified['inputs']]
    for ref in inputs:A.checked(ref)
    proof=dict(verified=True,original_Source=source_ref,new_source=source['new_source'],frontier_partition=partition_ref,namespace=ns_ref,
        passed=['all original Class/Code/PC/CP/cache bindings','explicit selected versus cached-only caller provenance','no caller selection or Java implementation added'],
        rejected=rejected,protocols=len(rows),qualification=qualified,complete_Source_inverse=Q.SOURCE_INVERSE,inputs=inputs,inputs_before_after_equal=True,Native_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,protocols=len(rows),cached_only_callers=len(qualified['cached_preflight_only_callers']),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('original','frontiers','namespace','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
