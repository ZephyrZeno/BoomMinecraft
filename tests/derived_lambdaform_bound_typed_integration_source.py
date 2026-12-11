"""Check actual BMH planning, frames, query rows and typed raw request bytes."""
from pathlib import Path
import argparse,copy,importlib.util,json,re
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('bound_integration_tests',ROOT/'scripts/derived-lambdaform-bound-typed-integration-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)


def run(context_module,candidate,output):
    s=importlib.util.spec_from_file_location('bound_integration_test_parent',context_module);P=importlib.util.module_from_spec(s);s.loader.exec_module(P);c=P.context()
    cr=P.artifact(candidate);can=P.read(cr);ns=P.read(can['namespace']);refs=can['Source_proofs'];support=P.read(refs['support']);carrier=P.read(support['compiler_slots']);cap=P.read(refs['capacity']);bm=P.read(cap['new_BSPC']);sorts=P.checked(bm['type_sort_table']).read_bytes();text=P.checked(support['assembly']).read_text('utf8');shape=P.read(ns['definition_source'])['entry_shape']
    roots=P.read(c['current_PE'])['root_scope'];loading=P.read(c['components']['Source_components']['definition_data']);cases=[]
    def reject(label,body):
        try:body()
        except ValueError:cases.append(dict(case=label,rejected=True));return
        raise AssertionError('Accepted '+label)
    def planned(n=ns):return M.plan(c['namespace'],n,roots,name_capacity=loading['name_capacity'],STE_rows=c['state']['STE_rows'],actual_objects=len(c['objects']))
    plan=planned();assert plan['hidden_methods']==16 and plan['hidden_fields']==8 and plan['root_scope']['selected_cells']==roots['selected_cells']+16;cases.append(dict(case='actual_source_bound_dimensions',verified=True))
    for label,mutate in[
        ('parent capacity',lambda n:n.update(old_type_capacity=1)),('named identity lost',lambda n:n.update(all_named_additions=[])),
        ('method identity gap',lambda n:n['slots'][0]['methods'][0].update(id=1)),
        ('entry name relabeled',lambda n:n['slots'][0]['methods'][0].update(name='invoke')),
        ('integer descriptor relabeled',lambda n:n['slots'][0]['methods'][0].update(descriptor='(Ljava/lang/Object;Ljava/lang/Object;)V')),
        ('Code relabeled',lambda n:n['slots'][0]['methods'][0].update(code_sha256='0'*64)),
        ('root span erased',lambda n:n['new_failure_root_spans'][0].update(count=1)),
    ]:
        bad=copy.deepcopy(ns);mutate(bad);reject(label,lambda bad=bad:planned(bad))
    metadata=P.read(refs['metadata']);trace,=[u for u in metadata['units']if u['role']=='contiguous-frames'];frames,records=M.project_frames(ns,c['units']['StackTraceElement-original-frame-ROM'],trace)
    assert len(records)==16 and frames['detail']['new_rows']-frames['detail']['old_rows']==16;cases.append(dict(case='complete_original_hidden_frames',verified=True))
    bad=copy.deepcopy(ns);bad['slots'][0]['methods'][0]['frame_flags']^=1;reject('hidden frame flags changed',lambda:M.project_frames(bad,c['units']['StackTraceElement-original-frame-ROM'],trace))
    queries,model=M.project_queries(ns,c['units']);assert len(queries)==5
    for query in queries:
        before=P.checked(c['units'][query['role']]['assembly']).read_text('utf8');pattern=r'(?ms)^(\w+) PROC[^\n]*\n.*?^\1 ENDP\n'
        assert [r.group()for r in re.finditer(pattern,before)]==[r.group()for r in re.finditer(pattern,query['text'])]and M.Q.row_counts(query['text'],query['role'])==ns['type_capacity'];cases.append(dict(case='complete_query_'+query['role'],verified=True))
    def review(car=carrier,asm=text):return M.review_sites(shape,car,ns,bm,sorts,asm)
    rows=review();assert len(rows)==8 and all(r['full_user_argument_ids']==[4591,109940]and r['result']==109944 for r in rows);cases.append(dict(case='exact_original_MHSI_int_vector',verified=True))
    for label,mutate in[
        ('integer type made Object',lambda s:s['user_parameter_type_ids'].__setitem__(1,4591)),
        ('integer raw type made Object',lambda s:s['raw_parameter_type_ids'].__setitem__(2,4591)),
        ('void return made Object',lambda s:s.update(return_type_id=4591)),
        ('implicit receiver erased',lambda s:s.update(raw_argument_count=2)),
        ('call occurrence lost',lambda s:s['occurrences'].clear()),('mode changed',lambda s:s.update(mode=1)),
    ]:
        bad=copy.deepcopy(carrier);mutate(bad['slots'][0]['call_sites'][0]);reject(label,lambda bad=bad:review(bad))
    cid=ns['slots'][0]['type_id'];cp=carrier['slots'][0]['call_sites'][0]['constant'];vector=f'boom_derived_sigpoly_types_{cid}_{cp} DWORD 4591,109940\n'
    assert text.count(vector)==1;reject('stored integer vector changed',lambda:review(asm=text.replace(vector,vector.replace('109940','4591'))))
    reject('raw request duplicated',lambda:review(asm=text+text))
    trailer=f' QWORD {bm["source_epoch"]},{bm["namespace_token"]},0\n'
    assert trailer in text
    reject('raw request reserved word truncated',lambda:review(asm=text.replace(trailer,trailer.replace(',0\n','\n'),1)))
    inputs=[P.artifact(__file__),P.artifact(M.__file__),P.artifact(context_module),cr,can['namespace'],ns['definition_source'],refs['metadata'],refs['support'],refs['capacity'],support['compiler_slots'],support['assembly'],cap['new_BSPC'],bm['type_sort_table'],c['state_ref'],c['current_PE'],c['components']['Source_components']['definition_data']]
    for ref in inputs:P.checked(ref)
    out=output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);file=out/'verification.json'
    file.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,plan=plan,new_raw_requests=rows,
        inputs=inputs,Source_only=True,game_or_COFF_or_PE_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),proof=P.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('context-module','candidate','output'):parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();run(args.context_module,args.candidate,args.output)
