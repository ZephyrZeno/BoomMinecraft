"""Check complete pending tables when every original operand is available."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('available_pending_test_API',ROOT/'scripts/original-pending-unavailable-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)


def run(args):
    A=F.A;original_check=A.checked;pins={};hits=0
    def checked(ref):
        nonlocal hits
        key=json.dumps(ref,sort_keys=True)
        if key not in pins:pins[key]=(ref,original_check(ref))
        else:hits+=1
        return pins[key][1]
    def read(ref):return json.loads(checked(ref).read_bytes())
    source_ref=A.artifact(args.original);source=read(source_ref);current=read(source['new_source'])
    dispatch_ref=A.artifact(args.dispatch);dispatch=read(dispatch_ref);ns_ref=A.artifact(args.namespace);ns=read(ns_ref);prefix=read(ns['base_prefix']);rejected=[]
    def reject(label,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(label);return
        raise AssertionError('Accepted '+label)
    A.checked=checked
    try:
        with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
            sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
            result=F.qualify(sources,current,source['source_delta'],dispatch);base=F.T.qualify(sources,current,source['source_delta'],dispatch)
            assert result['rows']==base['rows']and result['rows']and all(r['kind']=='unselected_method'for r in result['rows'])
            assert result['unavailable_original_operands']==[]and not F.unavailable_rows(result)
            assert len(result['rows'])==len(dispatch['unselected_target_UIDs'])and not result['provided_methods_added']and not result['original_Code_qualified']and result['no_dispatch_rows_removed']
            reject('unverified dispatch',lambda:F.qualify(sources,current,source['source_delta'],dict(dispatch,verified=False)))
            reject('omitted pending receiver target',lambda:F.qualify(sources,current,source['source_delta'],dict(dispatch,unselected_target_UIDs=dispatch['unselected_target_UIDs'][:-1])))
            bad=dict(current,selected_methods=dict(current['selected_methods']));bad['selected_methods'][str(dispatch['unselected_target_UIDs'][0])]={}
            reject('selected Code cannot become pending',lambda:F.qualify(sources,bad,source['source_delta'],dispatch))
            bad=copy.deepcopy(dispatch);bad['assembly']['digest']['sha256']='0'*64
            reject('changed dispatch assembly',lambda:F.qualify(sources,current,source['source_delta'],bad))
        previous_ref=A.artifact(args.previous);previous=checked(previous_ref).read_text(encoding='utf8');reuse=F.split(previous,result['rows'],result)
        assert len(reuse['new_records'])+len(reuse['retained_entries'])==len(result['rows'])and not reuse['existing_procedures_modified']
        samples=[result['rows'][i]for i in sorted({0,len(result['rows'])//2,len(result['rows'])-1})]
        samples=F.D.rows([{k:v for k,v in r.items()if k not in ('id','category')}for r in samples])
        assert F.indexed_split(previous,samples)[0]==F.R.split(previous,samples)
        reject('incomplete whole reuse inventory',lambda:F.split(previous,result['rows'][:-1],result))
        if reuse['new_records']:
            native=dict(verified=True,diagnostic_only=True,provided_methods_added=0,native_implementations_added=0,rows=[])
            projected=F.append(previous,reuse['new_records'],native,result);assert projected['all_previous_procedures_exact']and projected['whole_Source_inverse']and not projected['provided_methods_added']
            text=projected['assembly']
        else:text=previous
        inputs=[source_ref,source['new_source'],dispatch_ref,ns_ref,ns['base_prefix'],previous_ref,*result['inputs'],*base['inputs']]
        inputs +=[A.artifact(m.__file__)for m in (F,F.T,F.H,F.R,F.N,F.A,F.C,F.D)]+[A.artifact(__file__)]
        for ref in inputs:checked(ref)
    finally:A.checked=original_check
    for ref,path in pins.values():original_check(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,original_Source=source_ref,dispatch_Source=dispatch_ref,namespace=ns_ref,qualification=result,source_reuse=reuse,pending_targets=len(result['rows']),frozen_comparison_cases=len(samples),unavailable_original_operands=0,unavailable_fixture_not_relabelled_current=True,rejected=rejected,projected_SHA256=hashlib.sha256(text.encode()).hexdigest(),inputs=[ref for ref,path in pins.values()],inputs_before_after_equal=True,same_stage_cache_hits=hits,no_Java_implementation_added=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,pending=len(result['rows']),new=len(reuse['new_records']),retained=len(reuse['retained_entries']),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('original','dispatch','namespace','previous','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
