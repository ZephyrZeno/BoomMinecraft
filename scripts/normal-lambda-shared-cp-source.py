"""Complete original call-site provenance for one shared-CP REF5/9 factory.

This additive Source API delegates every single-occurrence site to the unchanged
published instance rule. Shared sites keep one factory/Class and require every
original method/Code/PC occurrence. No old rule, runtime or original Code changes.
"""
import copy
import hashlib
import importlib.util
import inspect
from pathlib import Path
import re
import sys


def installed_root():
    for path in Path(__file__).resolve().parents:
        if (path/'Cargo.toml').is_file()and(path/'scripts/normal-lambda-instance-source.py').is_file():return path
    raise ValueError('Installed normal Lambda source root unavailable')


ROOT=installed_root()
spec=importlib.util.spec_from_file_location('shared_cp_unchanged_instance_rule',ROOT/'scripts/normal-lambda-instance-source.py')
BASE=importlib.util.module_from_spec(spec);sys.modules[spec.name]=BASE;spec.loader.exec_module(BASE)
C,S,I=BASE.C,BASE.S,BASE.I
require=BASE.require
RULE='normal-lambda-shared-cp-public-instance-reference-v1'
POLICY=dict(BASE.POLICY,shared_CP_single_factory=True,all_original_Code_PC_occurrences_required=True,
    single_occurrence_source_results_delegated_unchanged=True,source_only_not_machine_admission=True)


def occurrences(sources,host,constant):
    raw=sources.raw(host);rows=[]
    require(len(host['method_ids'])==len(raw.methods),'Original host method inventory differs')
    for ident,method in zip(host['method_ids'],raw.methods):
        code=raw.code(method)
        if code:
            for op in I.stream(code['bytes']):
                if op['opcode']==186 and op['operand']['Constant']==constant:
                    rows.append(dict(method=ident,name=method['name'],descriptor=method['descriptor'],pc=op['pc'],
                        code_sha256=hashlib.sha256(code['bytes']).hexdigest()))
    require(rows and len({(r['method'],r['pc'])for r in rows})==len(rows),'Original CP occurrences missing or duplicated')
    return rows


_original=inspect.getsource(BASE.instance_site)
_before="require(len(occurrences)==1,'shared_constant_pool_entry_multiple_instructions_deferred')"
_after="require(len(occurrences)>1,'This versioned branch requires a real shared original CP')"
_origin="source_instruction=occurrences[0],binding_label="
_full="source_instruction=occurrences[0],source_instructions=occurrences,binding_label="
require(_original.count(_before)==_original.count(_origin)==1,'Exact published instance source seams')
_projected=_original.replace(_before,_after,1).replace(_origin,_full,1)
require(_projected.replace(_full,_origin,1).replace(_after,_before,1)==_original,'Complete original function inverse')
_scope=dict(BASE.__dict__,RULE=RULE)
exec(compile(_projected,str(Path(__file__).resolve()),'exec'),_scope)
_shared_site=_scope['instance_site']
SOURCE_INVERSE=dict(original_source=S.artifact(BASE.__file__),original_function_sha256=hashlib.sha256(_original.encode()).hexdigest(),
    projected_function_sha256=hashlib.sha256(_projected.encode()).hexdigest(),complete_original_function_inverse=True,
    edits=[dict(before=_before,after=_after),dict(before=_origin,after=_full)],
    all_receiver_access_module_loader_arity_cast_return_and_annotation_guards_unchanged=True)


def site(sources,host,constant):
    rows=occurrences(sources,host,constant)
    if len(rows)==1:return BASE.site(sources,host,constant)
    raw=sources.raw(host);tag,(bsm,_)=raw.cp[constant]
    require(tag==18,'Original InvokeDynamic constant required')
    _,args=raw.bootstraps[bsm]
    require(len(args)==3 and BASE.handle(raw,args[1])['reference_kind']in(5,9),'Shared static/private/constructor domains are not extended')
    contract=_shared_site(sources,host,constant)
    require(contract['source_instructions']==rows and contract['source_instruction']==rows[0],
        'Every shared occurrence equals the independently enumerated original Class')
    return contract


def instructions(contract):
    primary=contract['source_instruction'];rows=contract.get('source_instructions')
    if rows is None:
        require(contract['rule']!=RULE,'Shared rule requires the complete occurrence list')
        return [primary]
    require(contract['rule']==RULE and isinstance(rows,list)and len(rows)>1 and rows[0]==primary,
        'Shared occurrence list or primary differs')
    require(len({(row['method'],row['pc'])for row in rows})==len(rows),'Duplicate shared occurrence')
    require(all(set(row)=={'method','name','descriptor','pc','code_sha256'}and
        type(row['method'])is int and type(row['pc'])is int and row['pc']>=0 and
        re.fullmatch('[0-9a-f]{64}',row['code_sha256'])for row in rows),'Complete method/Code/PC provenance required')
    return rows


def verify_contract(sources,contract):
    rows=instructions(contract)
    actual=site(sources,sources.classes[contract['host']['class_id']],contract['constant'])
    require(actual==contract and rows==occurrences(sources,sources.classes[contract['host']['class_id']],contract['constant']),
        'Original Class/bootstrap/complete Code-PC contract differs')
    return copy.deepcopy(rows)


def instruction_origin(contract):
    rows=instructions(contract);primary=rows[0]
    result=dict(host_method=primary['method'],host_Code_sha256=primary['code_sha256'],
        site=contract['constant'],pc=primary['pc'])
    if len(rows)>1:result['host_instructions']=copy.deepcopy(rows)
    return result


def verify_instruction_origin(sources,contract,origin):
    rows=verify_contract(sources,contract);expected=instruction_origin(contract)
    require(all(origin.get(k)==v for k,v in expected.items()),'Generated origin lost or altered a complete source occurrence')
    require(('host_instructions'in origin)==(len(rows)>1),'Single/shared source-origin shape differs')
    return dict(verified=True,original_occurrence_count=len(rows),one_factory_binding=contract['binding_label'])


def selected_callers(sources,contract,selection):
    rows=verify_contract(sources,contract);answers=[]
    for row in rows:
        chosen=selection['selected_methods'].get(str(row['method']))
        expected=dict(class_id=contract['host']['class_id'],name=row['name'],descriptor=row['descriptor'],
            source_sha256=contract['host']['origin']['sha256'],code_sha256=row['code_sha256'])
        require(chosen==expected,'Every shared original caller must have the exact selected Code')
        funcs=selection['selected_function_sha256']
        require(funcs.get('boom_m'+str(row['method']))and funcs.get('boom_m'+str(row['method'])+'_body'),
            'Every shared caller needs its selected original entry/body')
        answers.append(dict(source_instruction=row,selected_original_method=chosen,
            entry_SHA256=funcs['boom_m'+str(row['method'])],body_SHA256=funcs['boom_m'+str(row['method'])+'_body']))
    return answers


def generated_class(contract):
    instructions(contract)
    return BASE.generated_class(contract)


def record(sources,contract,*,type_id,method_id,field_id,class_file,host_mirror):
    """Project only one explicitly allocated tail record; no allocation or write."""
    verify_contract(sources,contract)
    require(all(type(value)is int and value>=0 for value in(type_id,method_id,field_id)),'Explicit sparse allocation required')
    blob=generated_class(contract);raw=I.Source(blob);host=contract['host'];obj=sources.lookup('bootstrap','java/lang/Object')
    fields=[dict(id=field_id+i,index=i,name='c'+str(i),descriptor=ty,offset=i*8,reference=True,storage_bytes=8)
        for i,ty in enumerate(contract['captures'])]
    ref=dict(path=str(Path(class_file).resolve()),digest=dict(size=len(blob),sha256=hashlib.sha256(blob).hexdigest()))
    methods=[dict(id=method_id+i,class_id=type_id,name=m['name'],descriptor=m['descriptor'],access=m['access'],
        code_length=len(raw.code(m)['bytes']),code_sha256=hashlib.sha256(raw.code(m)['bytes']).hexdigest(),
        frame_flags=4|16|int(m['name']=='<init>'),original=False)for i,m in enumerate(raw.methods)]
    interface=sources.types[contract['interface']['class_id']]
    origin=dict(loader=host['origin']['loader'],binary_name=contract['generated_name'].replace('/','.'),
        source_id='boom:'+contract['rule'],jar_entry='<generated>/'+contract['generated_name']+'.class',java_class_major=65,
        sha256=ref['digest']['sha256'],generated=dict(generator=contract['rule'],abi=1,host_loader=host['origin']['loader'],
            host_class=host['name'],host_source_id=host['origin']['source_id'],host_sha256=host['origin']['sha256'],
            **instruction_origin(contract)))
    return dict(contract=copy.deepcopy(contract),class_file=ref,origin=origin,type_id=type_id,class_id=type_id,methods=methods,
        runtime_class_name=C.runtime_class_name(contract,type_id),object_constructor=C.source_member(sources,obj,'<init>','()V'),
        layout=dict(abi=2,payload_bytes=8*len(fields),reference_prefix=len(fields),fields=fields),
        type=dict(id=type_id,kind=1,marker_flags=0,parent_component=obj['id'],
            ancestors=sorted({obj['id'],interface['id']}|set(interface['ancestors'])),
            defining_loader=host['origin']['loader'],name=contract['generated_name'],source_sha256=origin['sha256']),
        class_mirror=dict(host_mirror,type_id=type_id,superclass=obj['id'],component=None,
            flags=(host_mirror['flags']&1)|2,raw_access=raw.access,major=65),new_arrays=[],
        array_of_generated_class_supported=False,class_initialization_state_initial=0,class_failure_root_initial=0,
        additional_instance_roots=False),blob
