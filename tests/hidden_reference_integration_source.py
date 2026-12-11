"""Pure declaration/root planning and complete Object/int packet rejection tests."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('hidden_reference_integration_tests',ROOT/'scripts/hidden-reference-integration-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)


def fixture(count):
    old=dict(type_capacity=10000,method_capacity=20000,field_capacity=30000,runtime_rows=9000,
             all_slots=[dict(type_id=9998)],templates=[dict(index=0)],all_named_additions=[dict(type_id=9999)],all_normal_additions=[])
    slots=[]
    for i in range(count):
        cid=10000+i
        slots.append(dict(type_id=cid,template_index=1,methods=[dict(id=20000+2*i+j,class_id=cid,name=name,access=8)
                                                              for j,name in enumerate(['invoke','<clinit>'])],
                          static_field=dict(id=30000+i,name='_D_0',access=24)))
    ns=dict(old,slots=slots,old_type_capacity=10000,old_method_capacity=20000,old_field_capacity=30000,
            type_capacity=10000+count,method_capacity=20000+2*count,field_capacity=30000+count,runtime_rows=9000+count,
            all_slots=old['all_slots']+slots,templates=old['templates']+[dict(index=1)],named_additions=[],
            new_failure_root_spans=[dict(symbol='test_roots',count=2*count)])
    roots=dict(total_spans=8,selected_spans=4,selected_cells=37,ordinary_static_cells=51,Class_module_loader_cells=10131)
    return old,ns,roots


def run(output):
    cases=[]
    def good(label,condition):
        assert condition,label;cases.append(dict(case=label,verified=True))
    def reject(label,body):
        try:body()
        except ValueError:cases.append(dict(case=label,rejected=True));return
        raise AssertionError('Accepted '+label)
    def planned(old,ns,roots):return M.plan(old,ns,roots,name_capacity=113,STE_rows=200,actual_objects=17)
    for count in (1,3,8):
        old,ns,roots=fixture(count);p=planned(old,ns,roots)
        good('declaration_derived_'+str(count),p['hidden_methods']==2*count and p['static_entry_rows']==count and
             p['root_scope']['selected_cells']==37+2*count and p['root_scope']['ordinary_static_cells']==51 and
             p['root_scope']['Class_module_loader_cells']==10131+count and p['STE_rows']==200+2*count)
    for label,mutate in [
        ('parent type tail changed',lambda n:n.update(old_type_capacity=9999)),
        ('type capacity changed',lambda n:n.update(type_capacity=n['type_capacity']+1)),
        ('method capacity changed',lambda n:n.update(method_capacity=n['method_capacity']+1)),
        ('field capacity changed',lambda n:n.update(field_capacity=n['field_capacity']+1)),
        ('runtime row capacity changed',lambda n:n.update(runtime_rows=n['runtime_rows']+1)),
        ('named Class lost',lambda n:n.update(all_named_additions=[])),
        ('old hidden slot lost',lambda n:n.update(all_slots=n['slots'])),
        ('foreign template',lambda n:n['slots'][0].update(template_index=0)),
        ('method identity gap',lambda n:n['slots'][0]['methods'][0].update(id=1)),
        ('method holder changed',lambda n:n['slots'][0]['methods'][0].update(class_id=1)),
        ('initializer relabeled',lambda n:n['slots'][0]['methods'][1].update(name='other')),
        ('ClassData made mutable',lambda n:n['slots'][0]['static_field'].update(access=8)),
        ('root cell erased',lambda n:n['new_failure_root_spans'][0].update(count=1)),
    ]:
        old,ns,roots=fixture(3);mutate(ns);reject(label,lambda old=old,ns=ns,roots=roots:planned(old,ns,roots))
    old,ns,roots=fixture(2);ids=dict(Object=1,I=2,V=3);sorts=bytearray([1]*ns['type_capacity']);sorts[2]=6;sorts[3]=10
    bspc=dict(type_capacity=ns['type_capacity'],canonical_type_ids=ids,source_epoch=7,namespace_token=8)
    shape=dict(invoke_sites=[dict(constant=22,invocation_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',invoke_PCs=[15]),
                            dict(constant=28,invocation_descriptor='(Ljava/lang/Object;)I',invoke_PCs=[31])])
    def carrier_for(shape):
        slots=[];assembly=''
        for reserved in ns['slots']:
            cid=reserved['type_id'];sites=[]
            for original in shape['invoke_sites']:
                cp=original['constant'];descriptor=original['invocation_descriptor'];count=descriptor.split(')')[0].count('Ljava/lang/Object;')
                ret=ids['I']if descriptor.endswith(')I')else ids['V']if descriptor.endswith(')V')else ids['Object'];args=[ids['Object']]*count
                sites.append(dict(constant=cp,invocation_descriptor=descriptor,mode=2,source_opcode=182,caller_type_id=cid,
                    entry_point='boom_mhn_invoke_exact_external',user_parameter_type_ids=args,raw_parameter_type_ids=[4941,*args],
                    return_type_id=ret,user_argument_count=count,raw_argument_count=count+1,
                    occurrences=[dict(method_ordinal=0,PC=pc,opcode=182)for pc in original['invoke_PCs']]))
                vector=f'boom_derived_sigpoly_types_{cid}_{cp}';pointer='OFFSET '+vector if count else'0'
                if count:assembly+=vector+' DWORD '+','.join(map(str,args))+'\n'
                assembly+=f'boom_derived_sigpoly_site_{cid}_{cp} DWORD 04953484Dh,1,64,2\n DWORD {count},{ret},{cid},{cp}\n QWORD {pointer}\n QWORD 7,8,0\n'
            slots.append(dict(definition=dict(runtime_type_id=cid),call_sites=sites))
        return dict(slots=slots),assembly
    carrier,assembly=carrier_for(shape)
    def review(carrier_=carrier,text=assembly,shape_=shape):return M.review_sites(shape_,carrier_,ns,bspc,bytes(sorts),text)
    rows=review();good('separate_Object_int_domains',len(rows)==4 and sum(row['result']==ids['I']for row in rows)==2)
    for label,mutate in [
        ('int relabeled Object',lambda s:s['call_sites'][1].update(return_type_id=ids['Object'])),
        ('int relabeled void',lambda s:s['call_sites'][1].update(return_type_id=ids['V'])),
        ('int descriptor relabeled',lambda s:s['call_sites'][1].update(invocation_descriptor='(Ljava/lang/Object;)V')),
        ('implicit receiver erased',lambda s:s['call_sites'][1].update(raw_parameter_type_ids=[ids['Object']])),
        ('argument type changed',lambda s:s['call_sites'][1].update(user_parameter_type_ids=[ids['I']])),
        ('foreign caller',lambda s:s['call_sites'][1].update(caller_type_id=1)),
        ('call occurrence erased',lambda s:s['call_sites'][1]['occurrences'].clear()),
        ('call domain erased',lambda s:s['call_sites'].pop()),
        ('CP aliased',lambda s:s['call_sites'][1].update(constant=22)),
        ('invokeBasic made invokeExact',lambda s:s['call_sites'][1].update(mode=1)),
    ]:
        bad=copy.deepcopy(carrier);mutate(bad['slots'][0]);reject(label,lambda bad=bad:review(bad))
    reject('raw request source truncated',lambda:review(text=assembly[:-1]))
    reject('raw request duplicated',lambda:review(text=assembly+assembly))
    reject('raw request namespace changed',lambda:review(text=assembly.replace('QWORD 7,8,0','QWORD 7,9,0')))
    for descriptor,pcs in [('()I',[9]),('(Ljava/lang/Object;)I',[2,17])]:
        variant=dict(invoke_sites=[dict(constant=9,invocation_descriptor=descriptor,invoke_PCs=pcs)])
        compiled,text=carrier_for(variant);good('independent_domain_'+descriptor,len(review(compiled,text,variant))==len(ns['slots']))
    output=output.resolve();assert output.is_relative_to(ROOT/'.boom')and not output.exists();output.mkdir(parents=True)
    A=importlib.util.spec_from_file_location('hidden_integration_test_io',ROOT/'scripts/original-source-delta.py');IO=importlib.util.module_from_spec(A);A.loader.exec_module(IO)
    target=output/'verification.json';target.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,
        inputs=[IO.artifact(__file__),IO.artifact(M.__file__)],fixtures_only=True,game_or_COFF_or_PE_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),receipt=IO.artifact(target))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args().output)
