"""Check complete dispatch coverage and explicit unavailable-operand stops."""
from pathlib import Path
import argparse,copy,importlib.util,json,types,zipfile

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('pending_unavailable_test_API',ROOT/'scripts/original-pending-unavailable-source.py')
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
    dispatch_ref=A.artifact(args.dispatch);dispatch=read(dispatch_ref);ns_ref=A.artifact(args.namespace);ns=read(ns_ref);prefix=read(ns['base_prefix'])
    rejected=[]
    def reject(name,call):
        try:call()
        except ValueError:rejected.append(name);return
        raise AssertionError('Accepted '+name)
    A.checked=checked
    try:
        with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
            sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
            result=F.qualify(sources,current,source['source_delta'],dispatch)
            assert len(result['rows'])==len(dispatch['unselected_target_UIDs'])and not result['provided_methods_added']and not result['original_Code_qualified']
            assert result['no_dispatch_rows_removed']and not result['unavailable_libraries_supplied']and not result['Code_execution_claimed']
            facts=result['unavailable_original_operands'];assert facts and all(not row['operand_verification_succeeded']and not row['implementation_supplied']for row in facts)
            assert {row['UID']for row in facts}=={row['method']['id']for row in result['rows']if row['kind']=='method'}
            assert len(F.unavailable_rows(result))==len(facts)
            fact=facts[0];host=sources.classes[fact['class_id']];raw=sources.raw(host);member=raw.methods[host['method_ids'].index(fact['UID'])]
            method=None
            for shard in sources.summary['shards']:
                with zipfile.ZipFile(shard['zip']['path'])as archive:
                    name='classes/'+str(host['id']).zfill(6)+'.json'
                    if name not in archive.namelist():continue
                    checked(shard['zip']);cached=json.loads(archive.read(name));method=next(m for m in cached['methods']if m['id']==fact['UID']);break
            assert method is not None and F.validate_pending(sources,host,raw,member,method)==fact
            def trial(label,mutate,ss=sources):
                bad=copy.deepcopy(method);mutate(bad)
                reject(label,lambda:F.validate_pending(ss,host,raw,member,bad))
            trial('failed stage cannot claim emitted Code',lambda m:m.update(assembly_emitted=True))
            trial('failed stage cannot claim verified operands',lambda m:m.update(operand_verified=True))
            trial('failed stage cannot name an assembly owner',lambda m:m.update(assembly_unit=0))
            trial('failed stage cannot carry resolved bindings',lambda m:m.update(bindings=[{}]))
            trial('noncanonical compiler diagnostic',lambda m:m.update(diagnostic='missing dependency'))
            trial('absent name must occur in the original call operand',lambda m:m.update(diagnostic='Definition required: absent/NotAnOriginalOperand from vanilla-application'))
            trial('original Code digest cannot change',lambda m:m.update(code_sha256='0'*64))
            resolved=types.SimpleNamespace(lookup=lambda loader,name:{'id':0})
            trial('available Class cannot be labelled unavailable',lambda m:None,resolved)
            reject('unverified dispatch',lambda:F.qualify(sources,current,source['source_delta'],dict(dispatch,verified=False)))
            reject('omitted full-table pending target',lambda:F.qualify(sources,current,source['source_delta'],dict(dispatch,unselected_target_UIDs=dispatch['unselected_target_UIDs'][:-1])))
        inputs=[source_ref,source['new_source'],dispatch_ref,ns_ref,ns['base_prefix'],*result['inputs']]
        previous_ref=A.artifact(args.previous);previous=checked(previous_ref).read_text(encoding='utf8');reuse=F.split(previous,result['rows'],result)
        assert len(reuse['new_records'])+len(reuse['retained_entries'])==len(result['rows'])and not reuse['existing_procedures_modified']
        legacy=[r for r in result['rows']if r['kind']=='unselected_method'];samples=[legacy[i]for i in sorted({0,len(legacy)//2,len(legacy)-1})]
        samples=F.D.rows([{k:v for k,v in r.items()if k not in('id','category')}for r in samples])
        assert F.indexed_split(previous,samples)[0]==F.R.split(previous,samples)
        index=F.RowIndex(previous)
        for ident in list(index.rows)[::max(1,len(index.rows)//3)][:3]:
            pattern=index.PREFIX+ident+index.SUFFIX
            assert index.findall(pattern,previous,F.re.M)==F.re.findall(pattern,previous,F.re.M)
        marker='boom_diagnostic_row1 DWORD '
        assert previous.count(marker)==1
        mutated=previous.replace(marker,'boom_diagnostic_row01 DWORD ',1);changed=F.RowIndex(mutated)
        pattern=index.PREFIX+'1'+index.SUFFIX
        assert changed.findall(pattern,mutated,F.re.M)==F.re.findall(pattern,mutated,F.re.M)==[]
        assert index.findall(pattern,mutated,F.re.M)==[]and index.fallbacks==1
        empty_native=dict(verified=True,diagnostic_only=True,provided_methods_added=0,native_implementations_added=0,rows=[])
        projected=F.append(previous,reuse['new_records'],empty_native,result)
        assert projected['all_previous_procedures_exact']and projected['whole_Source_inverse']and not projected['provided_methods_added']
        bad=copy.deepcopy(result);bad['unavailable_original_operands']=bad['unavailable_original_operands'][:-1]
        reject('missing unavailable operand provenance',lambda:F.unavailable_rows(bad))
        reject('omitted full pending reuse inventory',lambda:F.split(previous,result['rows'][:-1],result))
        pending_row=next(r for r in result['rows']if r['kind']=='method');badrow=copy.deepcopy(pending_row);badrow['source_sha256']='0'*64
        reject('changed unavailable append source',lambda:F.append(previous,F.D.rows([{k:v for k,v in badrow.items()if k not in('id','category')}]),empty_native,result))
        inputs.append(previous_ref)
        for m in(F,F.T,F.H,F.R,F.N,F.A,F.C,F.D):inputs.append(A.artifact(m.__file__))
        inputs.append(A.artifact(__file__))
        for ref in inputs:checked(ref)
    finally:A.checked=original_check
    for ref,path in pins.values():original_check(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,original_Source=source_ref,dispatch_Source=dispatch_ref,namespace=ns_ref,
        passed=['complete original dispatch replay and cache identity','real original Code names each absent operand Class','failed and selected Code states remain distinct','no library implementation or row pruning','indexed whole-line queries and complete frozen reuse outputs agree'],
        rejected=rejected,pending_targets=len(result['rows']),unavailable_original_operands=len(facts),qualification=result,
        source_reuse=reuse,projected_SHA256=__import__('hashlib').sha256(projected['assembly'].encode()).hexdigest(),
        unique_strict_input_pins=len(pins),same_stage_cache_hits=hits,all_distinct_inputs_rechecked=True,
        inputs=[ref for ref,path in pins.values()],Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,pending=len(result['rows']),unavailable=len(facts),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('original','dispatch','namespace','previous','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
