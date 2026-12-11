"""Pure batch-cursor tests; these fixtures are not observed or executable Classes."""
from pathlib import Path
import copy
import importlib.util
import json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('hidden_batch_test_API',ROOT/'scripts/generated-hidden-batch-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)


def fixtures():
    def ref(key):return dict(path=key,digest=dict(size=100,sha256=key*64))
    previous=dict(type_capacity=100,method_capacity=200,field_capacity=300,runtime_rows=90,name_units=7,
                  all_slots=[dict(type_id=99,static_field=dict(id=299))],templates=[dict(index=0,class_file=ref('a'))],
                  all_normal_additions=[dict(type_id=20)],all_named_additions=[dict(type_id=30)])
    def local(key,count):
        cf=ref(key);slots=[]
        for i in range(count):
            cid=100+i
            slots.append(dict(type_id=cid,class_id=cid,template_index=1,class_file=cf,source_sha256=cf['digest']['sha256'],
                              class_mirror=dict(type_id=cid),runtime_class_name='java.lang.invoke.LambdaForm$MH/0x'+format(cid,'016x'),
                              methods=[dict(id=200+2*i+j,class_id=cid,code_sha256='f'*64)for j in range(2)],static_field=dict(id=300+i)))
        return dict(parent=ref('p'),old_namespace=ref('n'),metadata_context=ref('m'),definition_profile=M.F.PROFILE,
                    flags=10,initialize=1,lookup_type=4925,old_type_capacity=100,type_capacity=100+count,
                    old_method_capacity=200,method_capacity=200+2*count,old_field_capacity=300,field_capacity=300+count,
                    old_runtime_rows=90,runtime_rows=90+count,slots=slots,all_slots=previous['all_slots']+slots,
                    templates=previous['templates']+[dict(index=1,class_file=cf)],class_file=cf,
                    all_normal_additions=previous['all_normal_additions'],all_named_additions=previous['all_named_additions'],named_additions=[],
                    parent_root_spans=5,planned_root_spans=6,new_failure_root_spans=[dict(symbol='boom_hidden_definition_roots_template1',count=2*count)])
    return previous,[local('b',2),local('c',1)]


def run(output):
    base,locals_=fixtures();original=copy.deepcopy((base,locals_));result,groups=M.combine(base,locals_);cases=[]
    assert (base,locals_)==original;cases.append('inputs not mutated')
    assert [r['type_id']for r in result['slots']]==[100,101,102]
    assert [m['id']for r in result['slots']for m in r['methods']]==list(range(200,206))
    assert [r['static_field']['id']for r in result['slots']]==[300,301,302];cases.append('contiguous disjoint type method field tails')
    assert [r['template_index']for r in result['slots']]==[1,1,2] and groups[1]['old_type_capacity']==102;cases.append('template and group-local cursor rebasing')
    assert result['all_slots'][:1]==base['all_slots'] and result['all_normal_additions']==base['all_normal_additions'] and result['all_named_additions']==base['all_named_additions'];cases.append('old mixed ledger exact')
    assert result['new_failure_root_spans']==[dict(symbol='boom_hidden_definition_roots_template1',count=4),dict(symbol='boom_hidden_definition_roots_template2',count=2)]
    assert result['planned_root_spans']==7 and result['additional_definition_root_cells']==6;cases.append('separate physical root spans')
    assert 'class_file'not in result and 'capture'not in result and 'definition_source'not in result;cases.append('no misleading singular batch source')
    for label,mutate in [
        ('foreign parent',lambda b,ls:ls[1]['parent'].update(path='foreign')),
        ('foreign namespace',lambda b,ls:ls[1]['old_namespace'].update(path='foreign')),
        ('old named record changed',lambda b,ls:ls[1].update(all_named_additions=[])),
        ('old hidden record changed',lambda b,ls:ls[1]['all_slots'][0].update(type_id=98)),
        ('local type cursor changed',lambda b,ls:ls[1]['slots'][0].update(type_id=104)),
        ('local mirror changed',lambda b,ls:ls[1]['slots'][0]['class_mirror'].update(type_id=104)),
        ('local method cursor changed',lambda b,ls:ls[1]['slots'][0]['methods'][0].update(id=205)),
        ('local method owner changed',lambda b,ls:ls[1]['slots'][0]['methods'][0].update(class_id=105)),
        ('local field cursor changed',lambda b,ls:ls[1]['slots'][0]['static_field'].update(id=301)),
        ('local root span changed',lambda b,ls:ls[1]['new_failure_root_spans'][0].update(count=3)),
        ('definition flags changed',lambda b,ls:ls[1].update(flags=7)),
        ('duplicate Classfile',lambda b,ls:ls.__setitem__(1,copy.deepcopy(ls[0]))),
        ('template capacity overflow',lambda b,ls:b.update(templates=[b['templates'][0]]*63)),
        ('empty batch',lambda b,ls:ls.clear()),
        ('identity capacity changed',lambda b,ls:ls[0].update(method_capacity=205)),
    ]:
        b=copy.deepcopy(original[0]);ls=[copy.deepcopy(r)for r in original[1]]
        # Break fixture aliases; a mutation must not accidentally change the base.
        for local in ls:
            local['all_slots']=copy.deepcopy(local['all_slots']);local['templates']=copy.deepcopy(local['templates'])
        mutate(b,ls)
        try:M.combine(b,ls)
        except ValueError:cases.append(label+' rejected')
        else:raise AssertionError('Accepted '+label)
    output=Path(output);output.mkdir();inputs=[M.F.A.artifact(p)for p in [__file__,M.__file__]]
    for ref in inputs:M.F.A.checked(ref)
    target=output/'verification.json';target.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,pure_structure_only=True,actual_Class_admission_not_claimed=True,inputs=inputs),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),receipt=M.F.A.artifact(target))),flush=True)
