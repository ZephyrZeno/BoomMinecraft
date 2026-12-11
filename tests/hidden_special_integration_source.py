"""Reject changed special declarations, full keys, call sites and wrappers."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


M=load('special_integration_tests',ROOT/'scripts/hidden-special-integration-source.py')
T=load('special_integration_fixtures',ROOT/'tests/hidden_reference_integration_source.py')


def run(candidate,output,current_units):
    cases=[]
    def good(label,condition):
        assert condition,label;cases.append(dict(case=label,verified=True))
    def reject(label,body):
        try:body()
        except (ValueError,KeyError):cases.append(dict(case=label,rejected=True));return
        raise AssertionError('Accepted '+label)
    for count in(1,3,8):
        old,ns,roots=T.fixture(count)
        for slot in ns['slots']:slot['methods'][0]['name']='invokeSpecial'
        p=M.plan(old,ns,roots,name_capacity=113,STE_rows=200,actual_objects=17)
        good('declaration_derived_'+str(count),p['hidden_methods']==2*count and p['static_entry_rows']==count and
             p['STE_rows']==200+2*count and p['root_scope']['selected_cells']==37+2*count)
        ns['slots'][0]['methods'][0]['name']='invoke'
        reject('generic_entry_not_special_'+str(count),lambda:M.plan(old,ns,roots,name_capacity=113,STE_rows=200,actual_objects=17))
    IO=M.F.A;read=M.F.N.read
    cr=IO.artifact(candidate);c=read(cr);ns=read(c['namespace']);refs=c['Source_proofs']
    support=read(refs['support']);carrier=read(support['compiler_slots']);capacity=read(refs['capacity']);bspc=read(capacity['new_BSPC'])
    sorts=IO.checked(bspc['type_sort_table']).read_bytes();text=IO.checked(support['assembly']).read_text('utf8')
    def review(carrier_=carrier,text_=text,ns_=ns,bspc_=bspc):return M.special_consumers(ns_,carrier_,text_,bspc_,sorts)
    result=review();good('complete_original_special_consumers',result['key_count']==len(ns['slots']) and
                         all(r['signature_kind']==3 and r['full_return_id']==bspc['canonical_type_ids']['V']for r in result['consumers']))
    for label,mutate in[
        ('kind changed',lambda s:s.update(signature_kind=1)),
        ('result changed',lambda s:s.update(return_type_id=bspc['canonical_type_ids']['Object'])),
        ('int argument relabeled',lambda s:s['raw_parameter_type_ids'].__setitem__(2,bspc['canonical_type_ids']['Object'])),
        ('MemberName erased',lambda s:s['raw_parameter_type_ids'].pop()),
        ('implicit receiver added',lambda s:s['key_model'].update(implicit_MethodHandle_receiver=True)),
        ('original PC changed',lambda s:s['occurrences'][0].update(PC=s['occurrences'][0]['PC']+1)),
        ('source call erased',lambda s:s['key_model']['original_selected_uses'][0].update(PCs=[])),
        ('caller identity changed',lambda s:s['key_model']['caller'].update(id=1)),
        ('original declaration changed',lambda s:s.update(original_declaration_uid=46747)),
        ('packet digest changed',lambda s:s['key_model'].update(canonical_BSGN_SHA256='0'*64)),
        ('namespace changed',lambda s:s['key_model'].update(namespace_token=s['key_model']['namespace_token']+1)),
    ]:
        bad=copy.deepcopy(carrier);mutate(bad['slots'][0]['call_sites'][0]);reject(label,lambda bad=bad:review(bad))
    reject('wrapper duplicated',lambda:review(text_=text+text))
    first=carrier['slots'][0]['call_sites'][0];key=first['key_symbol']
    reject('wrapper raw argv changed',lambda:review(text_=text.replace('lea r8,'+key,'lea r9,'+key)))
    reject('complete key erased',lambda:review(text_=text.replace(key+' LABEL BYTE',key+'_wrong LABEL BYTE')))
    bad=copy.deepcopy(carrier);bad['slots'].pop();reject('slot erased',lambda:review(bad))
    metadata=read(refs['metadata']);trace,=[u for u in metadata['units']if u['role']=='contiguous-frames']
    frame_owner=current_units['StackTraceElement-original-frame-ROM']
    frame_plan,records=M.project_frames(ns,frame_owner,trace)
    good('complete_original_hidden_frames',len(records)==2*len(ns['slots']) and
         frame_plan['detail']['new_rows']-frame_plan['detail']['old_rows']==len(records))
    bad=copy.deepcopy(ns);bad['slots'][0]['methods'][0]['frame_flags']^=1
    reject('hidden frame flags changed',lambda:M.project_frames(bad,frame_owner,trace))
    output=output.resolve();assert output.is_relative_to(ROOT/'.boom')and not output.exists();output.mkdir(parents=True)
    value=dict(verified=True,case_count=len(cases),cases=cases,actual_consumer_review=result,
        inputs=[IO.artifact(__file__),IO.artifact(M.__file__),IO.artifact(T.__file__),cr,c['namespace'],refs['support'],refs['capacity'],
                support['compiler_slots'],support['assembly'],capacity['new_BSPC'],bspc['type_sort_table'],
                refs['metadata'],trace['assembly'],trace['object'],frame_owner['assembly'],frame_owner['object']],
        source_validation_only=True,game_or_COFF_or_PE_executed=False,full_game_ready=False)
    file=output/'verification.json';file.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),proof=IO.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--candidate',type=Path,required=True)
    parser.add_argument('--owners',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();run(args.candidate,args.output,M.F.N.read(M.F.A.artifact(args.owners))['units'])
