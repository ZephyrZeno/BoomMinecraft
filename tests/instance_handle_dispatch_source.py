"""Replay full instance handle selection and compare shared original compiler tables."""
from pathlib import Path
import argparse,copy,importlib.util,json,zipfile
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('handle_dispatch_test_API',ROOT/'scripts/instance-handle-dispatch-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)


def run(args):
    A=F.A;proof_ref=A.artifact(args.source);proof=json.loads(A.checked(proof_ref).read_bytes());ns_ref=proof['namespace'];ns=json.loads(A.checked(ns_ref).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes());rejected=[];compared=[]
    def reject(label,call):
        try:call()
        except ValueError:rejected.append(label);return
        raise AssertionError('Unexpected dispatch acceptance: '+label)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));result=F.qualify(sources,ns_ref,proof_ref);image=F.Image(sources,ns_ref)
        dispatch=sources.summary['dispatch']['index'];A.checked(dispatch);wanted={(t['member']['uid'],t['member']['interface']):t for t in proof['tables']}
        with zipfile.ZipFile(dispatch['path'])as z:
            for line in z.open('tables.jsonl'):
                old=json.loads(line);key=old['resolved_method'],old['interface']
                if key not in wanted or old['diagnostic']is not None:continue
                new=wanted[key];original=[r for r in new['rows']if r['receiver']<prefix['original_ranges']['types']]
                assert original==old['rows']and(new['array_target'],new['array_error'])==(old['array_target'],old['array_error'])
                compared.append(dict(member=key[0],interface=key[1],original_table=old['id'],original_rows=len(original)))
        assert compared and result['rows']and result['derived_receivers']==len(prefix['generated'])+len(ns['all_slots'])+len(ns['all_normal_additions'])
        def trial(label,mutate):
            bad=copy.deepcopy(proof);mutate(bad);reject(label,lambda:F.validate_tables(image,bad))
        nonempty=next(i for i,t in enumerate(proof['tables'])if t['rows']);live=next((i,j)for i,t in enumerate(proof['tables'])for j,r in enumerate(t['rows'])if r['target']is not None)
        trial('receiver row omitted',lambda p:p['tables'][nonempty]['rows'].pop())
        trial('target UID changed',lambda p:p['tables'][live[0]]['rows'][live[1]].update(target=0))
        trial('runtime error substituted for real target',lambda p:p['tables'][live[0]]['rows'][live[1]].update(target=None,error=14))
        trial('original Class digest changed',lambda p:p['tables'][0]['member'].update(class_sha256='0'*64))
        trial('declaration access weakened',lambda p:p['tables'][0]['member'].update(access=p['tables'][0]['member']['access']|8))
        trial('namespace relabelled',lambda p:p['namespace']['digest'].update(sha256='0'*64))
        trial('complete receiver flag removed',lambda p:p.update(complete_receiver_inventory=False))
        trial('target execution falsely claimed',lambda p:p.update(original_target_execution_proven=True))
        trial('assembly digest changed',lambda p:p['assembly']['digest'].update(sha256='0'*64))
    inputs=result['inputs']+[dispatch,A.artifact(__file__),A.artifact(F.__file__)];seen={}
    for ref in inputs:
        key=json.dumps(ref,sort_keys=True)
        if key not in seen:A.checked(ref);seen[key]=ref
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    result=dict(verified=True,source=proof_ref,namespace=ns_ref,passed=['full raw-Class selector and Rust producer agree','complete retained/generated receiver ledger','shared original tables remain byte-equivalent in their receiver prefix','complete invocation/data source replay','identity and target corruption refused'],rejected=rejected,tables=len(proof['tables']),rows=result['rows'],derived_receivers=result['derived_receivers'],cached_original_comparisons=compared,inputs=list(seen.values()),inputs_before_after_equal=True,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,tables=result['tables'],rows=result['rows'],cached_tables=len(compared),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
