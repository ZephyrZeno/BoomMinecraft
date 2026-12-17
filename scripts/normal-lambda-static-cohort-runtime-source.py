"""Runtime Source for single/shared reference and exact int/float Classes."""
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


F=load('static_cohort_runtime_sites','normal-lambda-static-cohort-source.py')
C=F.C
S=load('static_cohort_runtime_original_batch','normal-lambda-static-batch-source.py')
B=load('static_cohort_runtime_original_metadata','post-hidden-normal-batch-runtime-source.py')
V=load('static_cohort_runtime_reference_Class','verify-normal-lambda-shared-cp-source.py')
EV=load('static_cohort_runtime_int_Class','verify-normal-lambda-exact-primitive-source.py')
U=load('static_cohort_runtime_scalar_fields','normal-lambda-primitive-runtime-source.py')
require=F.require


def semantics(blob,plan,record=None):
    require(F.domain(plan),'Qualified static reference/int program required')
    return(EV if plan['rule']==F.E.RULE else V).semantics(blob,plan,record)


def record_semantics(record,blob):
    require(record['origin']['generated']['generator']==record['contract']['rule'],'Actual original generator identity required')
    return semantics(blob,record['contract'],record)


def record_layout(plan,fields):
    return dict(F.capture_layout(plan),fields=fields)


record,RECORD_INVERSE=F.H.project(S.RECORD.record,[
    ("fields=[dict(id=field_id+i,index=i,name='c'+str(i),descriptor=ty,offset=i*8,reference=True,storage_bytes=8)\n        for i,ty in enumerate(contract['captures'])]",
     "fields=[dict(field,id=field_id+i)for i,field in enumerate(F.capture_layout(contract)['fields'])]"),
    ('layout=dict(abi=2,payload_bytes=8*len(fields),reference_prefix=len(fields),fields=fields)',
     'layout=record_layout(contract,fields)')],
    dict(F=F,verify_contract=F.verify_contract,generated_class=F.generated_class,instruction_origin=F.instruction_origin,record_layout=record_layout))


def validate_fields(record,raw,fid):
    plan=record['contract'];expected=F.capture_layout(plan)
    fields=[dict(f,id=fid+i)for i,f in enumerate(expected['fields'])]
    require(record['layout']==dict(expected,fields=fields)and len(raw.fields)==len(fields),'Exact declared int/reference capture layout and tail')
    for field,decl in zip(fields,raw.fields):
        require((field['name'],field['descriptor'],0x1012)==(decl['name'],decl['descriptor'],decl['access']),'Actual capture declaration differs')


_old_layout="""fs=record['layout']['fields'];require(record['layout']==dict(abi=2,payload_bytes=8*len(fs),reference_prefix=len(fs),fields=fs)and
        len(fs)==len(plan['captures']),'Reference normal capture layout')
    for index,(field,decl,descriptor)in enumerate(zip(fs,raw.fields,plan['captures'])):
        require(field==dict(id=fid+index,index=index,name='c'+str(index),descriptor=descriptor,offset=8*index,reference=True,storage_bytes=8)and
            decl['access']==0x1012,'Actual synthetic private final capture declaration and tail ID')"""
normal_record,NORMAL_RECORD_INVERSE=F.H.project(B.normal_record,[
    (_old_layout,"validate_fields(record,raw,fid)"),
    ("expected=(CONSTRUCTOR.X if plan['rule']==CONSTRUCTOR.X.RULE else V.X).instruction_origin(plan)","expected=F.instruction_origin(plan)")],
    dict(F=F,record_semantics=record_semantics,validate_fields=validate_fields))
_namespace,NAMESPACE_INVERSE=F.H.project(B.namespace,[],dict(normal_record=normal_record))


def namespace(*args):
    result=_namespace(*args);fields=[f for g in result['new_normal_additions']for f in g['layout']['fields']]
    return dict(result,new_capture_fields=len(fields),new_reference_fields=sum(f['reference']for f in fields),new_scalar_fields=sum(not f['reference']for f in fields))


_propose,PROPOSE_INVERSE=F.H.project(S.propose,[
    ('contracts.append(C.site(sources, sources.classes[host], constant))','contracts.append(F.site(sources, sources.classes[host], constant))'),
    ("record['layout']['reference_prefix'] == len(contract['captures'])","record['layout']['reference_prefix'] == sum(F.C.reference(t)for t in contract['captures'])")],dict(F=F,RECORD=types.SimpleNamespace(record=record)))


def propose(sources,namespace,selection,requests,host_mirrors,class_path):
    result=_propose(sources,namespace,selection,requests,host_mirrors,class_path)
    cid,uid,fid=(namespace[k]for k in('type_capacity','method_capacity','field_capacity'))
    for g in result['records']:
        F.verify_contract(sources,g['contract']);normal_record(g,result['class_bytes'][cid],cid,uid,fid)
        cid+=1;uid+=3;fid+=len(g['layout']['fields'])
    require((cid,uid,fid)==tuple(result['proposed_capacities'][k]for k in('type_capacity','method_capacity','field_capacity')),'Complete explicit static-cohort tail')
    return result


def render(records,sources,failure_symbol):
    assembler=load('static_cohort_runtime_assembly','normal-lambda-static-cohort-assembly.py')
    renderer,inverse=F.H.project(S.render,[
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']), 'Complete original static cohort required')")],dict(F=F,ASM=assembler))
    result=renderer(records,sources,failure_symbol);result['renderer_source_inverse']=inverse;return result


def append_normal_fields(rows,arena,ranges,records):
    for g in records:
        require(g['type_id']==len(ranges),'Whole actual UFMP Class order');ranges.append([len(rows),len(g['fields'])])
        for f in g['fields']:
            shape=U.field_shape(f['descriptor']);require(f['id']==len(rows)and f['access']==0x1012 and all(f[k]==shape[k]for k in('reference','storage_bytes')),'Real int/reference Field64')
            encoded=f['name'].encode('utf-16-le');units=[int.from_bytes(encoded[i:i+2],'little')for i in range(0,len(encoded),2)]
            rows.append(dict(id=f['id'],class_id=g['type_id'],class_sha256=g['source_sha256'],field_index=f['index'],name=f['name'],descriptor=f['descriptor'],access=f['access'],
                kind=shape['kind'],storage_bytes=shape['storage_bytes'],reference=shape['reference'],name_offset=len(arena),name_units=len(units),address_map=f['id']));arena.extend(units)


def constructor_params(g,row,ids):
    descriptors=[f['descriptor']for f in g['fields']];require(len(descriptors)==len(ids),'Complete CINV descriptor bindings')
    result=f'provider_cinvoke_params{row} LABEL BYTE\n'
    for field,tid in zip(g['fields'],ids):
        descriptor=field['descriptor']
        if C.reference(descriptor):result+=f' DWORD 8,{tid}\n QWORD OFFSET boom_t{tid}\n'
        else:
            require(descriptor in ('Z','I','F'),'Expected a boolean, int or float capture')
            if descriptor == 'Z':
                require(field['reference'] is False and field['storage_bytes'] == 1,
                        'Boolean constructor argument must refer to a one-byte scalar field')
            kind='ZBCSIJFD'.index(descriptor);result+=f' DWORD {kind},{tid}\n QWORD 0\n'
    return result


append_constructor_sites,CINV_INVERSE=F.H.project(B.append_constructor_sites,[
    ("data+=f'provider_cinvoke_params{row} LABEL BYTE\\n'+''.join(f' DWORD 8,{t}\\n QWORD OFFSET boom_t{t}\\n'for t in ids)","data+=constructor_params(g,row,ids)"),
    ("{f'boom_t{t}'for t in ids}","{f'boom_t{t}'for t,f in zip(ids,g['fields'])if f['reference']}")],dict(constructor_params=constructor_params))
project_units,RUNTIME_INVERSE=F.H.project(B.project_units,[],dict(normal_record=normal_record,append_normal_fields=append_normal_fields,append_constructor_sites=append_constructor_sites))


M=load('static_cohort_runtime_members','normal-lambda-batch-members-source.py')
_old_member_layout="""expected_fields = [dict(id=field['id'],index=i,name='c'+str(i),descriptor=ty,offset=8*i,reference=True,storage_bytes=8)
                               for i,(field,ty) in enumerate(zip(fields,captures))]
            require(len(fields) == len(captures) and record['layout'] == dict(
                abi=2,payload_bytes=8*len(captures),reference_prefix=len(captures),fields=expected_fields),
                'Exact reference capture declaration order, storage and GC prefix required')"""


def member_layout(record):
    fields=record['layout']['fields'];expected=F.capture_layout(record['contract'])
    require(record['layout']==dict(expected,fields=[dict(f,id=old['id'])for f,old in zip(expected['fields'],fields)])and len(fields)==len(expected['fields']),
        'Exact independent declared int/reference member layout')


_members,MEMBER_INVERSE=F.H.project(M.model,[
    ("record['contract']['rule'] == V.C.RULE and record['contract']['implementation']['reference_kind'] == 6 and\n                    all(V.C.reference(t) for t in captures)","PROFILE.domain(record['contract'])"),
    (_old_member_layout,'member_layout(record)'),
    ("reference=True,storage_bytes=8))","reference=field['reference'],storage_bytes=field['storage_bytes']))")],
    dict(PROFILE=F,member_layout=member_layout,V=types.SimpleNamespace(C=C,I=C.I,semantics=semantics)))


def members(sources,records,namespace,assemblies,type_ids,nestmate_proof):
    cid,uid,fid=(namespace['old_'+k]for k in('type_capacity','method_capacity','field_capacity'))
    for g in records:
        F.verify_contract(sources,g['contract']);normal_record(g,B.checked(g['class_file']).read_bytes(),cid,uid,fid);cid+=1;uid+=3;fid+=len(g['layout']['fields'])
    require((cid,uid,fid)==tuple(namespace[k]for k in('type_capacity','method_capacity','field_capacity')),'Complete actual member/capture tail')
    return _members(records,namespace,assemblies,type_ids,nestmate_proof,reference_captures=True)
