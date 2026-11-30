"""Reserve independent identities for an observed static hidden-Class template.

This development source operation does not compile, publish or execute a Class.
It preserves the complete previous ledger and accepts only the current bounded
LambdaForm/ClassData domain. The bytecode compiler owns Code admission.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys


DMH_STATIC_DESCRIPTORS=(
    '(Ljava/lang/Object;Ljava/lang/Object;I)Ljava/lang/Object;',
    '(Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V',
)
DMH_SPECIAL_DESCRIPTORS=(
    '(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V',
    '(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)I',
)
MH_DELEGATE_DESCRIPTORS=(
    '(Ljava/lang/Object;Ljava/lang/Object;ILjava/lang/Object;)V',
)


def require(value,message):
    if not value:raise ValueError(message)


def artifact(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),digest=dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest()))


def checked(ref):
    require(artifact(ref['path'])==ref,'Source artifact changed: '+ref['path'])
    return Path(ref['path'])


def read(ref):return json.loads(checked(ref).read_text(encoding='utf-8'))


def declared_fields(slot):
    """Count both old static cells and separately source-proven instance fields."""
    return slot['fields']if slot.get('definition_profile')=='caller-captured-reference-lambda'else[slot['static_field']]if 'static_field'in slot else[]


def _module(name,file):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    module=importlib.util.module_from_spec(spec);sys.modules[name]=module;spec.loader.exec_module(module);return module


def static_entry_pair(methods):
    """Extract the sole ordinary static entry, retaining original ordinals.

    This source-only domain keeps entry ordinal0 and the real initializer at1.
    Names and full descriptors come from the original Classfile; Code admission
    remains the compiler's responsibility rather than a method-name whitelist.
    """
    require(len(methods)==2 and methods[0]['access']==methods[1]['access']==8 and
            methods[1]['name']=='<clinit>' and methods[1]['descriptor']=='()V',
            'One original static entry followed by the real static initializer required')
    name=methods[0]['name']
    require(isinstance(name,str) and name and not any(c in name for c in '.;[/<>\0'),
            'Ordinary unqualified non-initializer method name required')
    parameters,_=_module('hidden_static_entry_descriptor','normal-methods-source.py').descriptor_types(methods[0]['descriptor'])
    require(sum(2 if p in('J','D')else 1 for p in parameters)<=255,'Bounded original static method parameter slots required')
    return methods[0]


def validate_entry_descriptor(profile,descriptor):
    require(profile in ('lambdaform-mh','lambdaform-dmh-static','lambdaform-dmh-special','lambdaform-mh-delegate','lambdaform-mh-static-entry'),'Unsupported captured-Class profile')
    if profile=='lambdaform-dmh-static':
        require(descriptor in DMH_STATIC_DESCRIPTORS,'Only the observed exact Object/I DMH static descriptors are admitted')
    elif profile=='lambdaform-dmh-special':
        require(descriptor in DMH_SPECIAL_DESCRIPTORS,'Only the observed exact Object/I DMH special descriptor is admitted')
    elif profile=='lambdaform-mh-delegate':
        require(descriptor in MH_DELEGATE_DESCRIPTORS,'Only the observed exact Object/I MH delegate descriptor is admitted')


def _dimensions(metadata,old):
    units={u['role']:u for u in metadata['units']}
    globals_=checked(units['runtime-globals']['assembly']).read_text(encoding='utf-8')
    fields=checked(units['Unsafe-field-pool']['assembly']).read_text(encoding='utf-8')
    rows=re.findall(r'^boom_runtime_type_map DWORD 052545950h,2,(\d+),(\d+)$',globals_,re.MULTILINE)
    ufmp=re.findall(r'^boom_java_unsafe_field_pool DWORD 055464D50h,2,(\d+),(\d+)\n(?: QWORD [^\n]+\n){3} DWORD (\d+),(\d+),[^\n]+,64$',fields,re.MULTILINE)
    require(len(rows)==len(ufmp)==1,'Exact current RTYP and UFMP source headers required')
    runtime_rows,typecap=map(int,rows[0]);field_types,fieldcap,names,pages=map(int,ufmp[0])
    require(typecap==field_types==old['type_capacity'] and fieldcap==old['field_capacity'] and pages==(fieldcap+1023)//1024,'Prior source capacity dimensions differ')
    for key,value in (('runtime_rows',runtime_rows),('name_units',names)):
        require(key not in old or old[key]==value,'Prior namespace/source '+key+' differs')
    return runtime_rows,names


def reserve_namespace(parent,previous,capture,*,capacity_per_template=8,profile='lambdaform-mh',ir_api=None,frame_api=None,definition_source=None):
    """Return an append-only source ledger over exact, captured Classfile bytes."""
    if profile=='caller-sensitive-injected-invoker':
        return _reserve_injected(parent,previous,capture,capacity_per_template,definition_source,ir_api,frame_api)
    if profile=='caller-captured-reference-lambda':
        C=_module('hidden_captured_namespace','derived-captured-lambda-source.py')
        from types import SimpleNamespace
        return C.reserve(parent,previous,capture,capacity_per_template,definition_source,
                         namespace_api=SimpleNamespace(read=read,checked=checked,artifact=artifact,_dimensions=_dimensions),
                         ir_api=ir_api,frame_api=frame_api)
    require(type(capacity_per_template)is int and 1<=capacity_per_template<=4096,'Bounded positive identity reservation required')
    old=read(previous);build=read(parent);request=read(capture);blob=checked(request['classfile']).read_bytes()
    metadata=read(build['metadata_candidate'])
    require(build['linked'] and metadata['derived_namespace']==previous,'The previous namespace must belong to the actual linked parent')
    require(request['parent_build']==parent,'Captured request must come from that exact parent')
    require(request['offset']==0 and request['length']==len(blob) and 0<len(blob)<=1048576,'Complete bounded captured Classfile required')
    require(request['initialize']==1 and request['definition_flags']==10 and request['lookup_class']['represented_type_id']==4925 and
        request['lookup_class']['loader_index']==request['lookup_class']['module_index']==0 and request['loader_argument']['oop']==request['protection_domain']['oop']==0 and
        request['class_data']['type_id']==4925,'Unsupported hidden definition/lookup/ClassData domain')
    ir_api=ir_api or _module('hidden_namespace_IR','verify-translation-ir.py')
    frame_api=frame_api or _module('hidden_namespace_frames','verify-batch-frames.py')
    profiles={'lambdaform-mh':('java/lang/invoke/LambdaForm$MH','invoke'),
              'lambdaform-mh-static-entry':('java/lang/invoke/LambdaForm$MH',None),
              'lambdaform-dmh-static':('java/lang/invoke/LambdaForm$DMH','invokeStatic'),
              'lambdaform-dmh-special':('java/lang/invoke/LambdaForm$DMH','invokeSpecial'),
              'lambdaform-mh-delegate':('java/lang/invoke/LambdaForm$MH','delegate')}
    require(profile in profiles,'Unsupported captured-Class profile')
    expected_name,expected_method=profiles[profile]
    raw=ir_api.Source(blob);owner,methods=frame_api.original_methods(blob)
    require(owner==raw.name==request['name']['text']==expected_name and raw.access==0x30 and raw.parent=='java/lang/Object' and
        not raw.interfaces and int.from_bytes(blob[6:8],'big')==65,'Unsupported hidden Class declaration')
    generic=profile=='lambdaform-mh-static-entry'
    if generic:static_entry_pair(methods)
    require(len(raw.fields)==1 and len(methods)==2 and (generic or [m['name']for m in methods]==[expected_method,'<clinit>']) and
        methods[0]['access']==8 and (methods[1]['descriptor'],methods[1]['access'])==('()V',8),'Supported static entry/initializer declarations required')
    validate_entry_descriptor(profile,methods[0]['descriptor'])
    field=raw.fields[0]
    require((field['name'],field['descriptor'],field['access'])==('_D_0','Ljava/lang/invoke/LambdaForm;',0x18),'Unsupported hidden static storage layout')
    require(all(n not in ('InnerClasses','EnclosingMethod','NestHost','NestMembers')for n,_ in raw.attrs),'Hidden nesting attributes require separate support')
    prior_slots=copy.deepcopy(old.get('all_slots',old['slots']))
    templates=copy.deepcopy(old.get('templates',[dict(index=0,class_file=old['class_file'])]))
    require(0<len(templates)<64 and [t['index']for t in templates]==list(range(len(templates))),'Contiguous explicit template directory required')
    for slot in prior_slots:
        if 'template_index'not in slot:slot['template_index']=0
        slot.setdefault('class_file',templates[slot['template_index']]['class_file'])
        require(slot['source_sha256']==slot['class_file']['digest']['sha256']==templates[slot['template_index']]['class_file']['digest']['sha256'],'Prior slot/template source differs')
    require(request['classfile']['digest']['sha256']not in {t['class_file']['digest']['sha256']for t in templates},'Template already exists; do not assign a new template ordinal')
    base=old.get('definition_type_base',prior_slots[0]['type_id']);oldtypes=old['type_capacity'];oldfields=old['field_capacity'];oldmethods=old['method_capacity']
    require([s['type_id']for s in prior_slots]==list(range(base,oldtypes)) and oldtypes-base==len(prior_slots),'The complete prior hidden identity suffix is required')
    require(max(m['id']for s in prior_slots for m in s['methods'])+1==oldmethods and max(f['id']for s in prior_slots for f in declared_fields(s))+1==oldfields,'Prior method/field cursors differ')
    require(len(prior_slots)+capacity_per_template<=4096,'Hidden definition bank capacity exceeded')
    base_prefix=old.get('base_prefix')or old.get('prefix')
    while base_prefix is None:
        old_base=read(old['old_namespace']);base_prefix=old_base.get('base_prefix')or old_base.get('prefix')
        require(base_prefix is not None,'Explicit original source prefix required')
    checked(base_prefix);slots=[];ordinal=len(templates)
    for i in range(capacity_per_template):
        typ=oldtypes+i;slot=copy.deepcopy(prior_slots[0]);slot.update(type_id=typ,class_id=typ,template_index=ordinal,class_file=request['classfile'],source_sha256=request['classfile']['digest']['sha256'])
        if generic:slot['definition_profile']=profile
        slot['class_mirror']['type_id']=typ;slot['runtime_class_name']=raw.name.replace('/','.')+'/0x'+format(typ,'016x')
        slot['static_field'].update(id=oldfields+i,index=0,name=field['name'],descriptor=field['descriptor'],access=field['access']);slot['methods']=[]
        for j,method in enumerate(methods):
            code=raw.code(raw.methods[j]);require(code is not None,'Original Java Code required')
            slot['methods'].append(dict(id=oldmethods+len(methods)*i+j,class_id=typ,ordinal=j,name=method['name'],descriptor=method['descriptor'],access=method['access'],
                code_length=len(code['bytes']),code_sha256=hashlib.sha256(code['bytes']).hexdigest(),frame_flags=frame_api.flags(raw.name,method,True,True,False)))
        slots.append(slot)
    oldrows,oldnames=_dimensions(metadata,old);newfields=oldfields+len(slots)
    require(max(oldtypes+len(slots),oldmethods+2*len(slots),newfields)<2**32,'Namespace exceeds native uint32 fields')
    return dict(schema=2,scope='independent identities appended for one actual captured Classfile; prior Code and identities preserved',parent=parent,old_namespace=previous,base_prefix=base_prefix,
        capture=capture,class_file=request['classfile'],flags=10,initialize=1,lookup_type=4925,old_type_capacity=oldtypes,type_capacity=oldtypes+len(slots),old_method_capacity=oldmethods,method_capacity=oldmethods+2*len(slots),
        old_field_capacity=oldfields,field_capacity=newfields,old_name_units=oldnames,name_units=oldnames+len(field['name'].encode('utf-16-le'))//2*len(slots),pages=(newfields+1023)//1024,
        old_runtime_rows=oldrows,runtime_rows=oldrows+len(slots),definition_type_base=base,definition_capacity=len(prior_slots)+len(slots),slots=slots,all_slots=prior_slots+slots,
        templates=templates+[dict(index=ordinal,class_file=request['classfile'])],additional_definition_root_cells=2*len(slots),total_definition_root_cells=2*sum('static_field'in s for s in prior_slots+slots),
        profile='fixed image/no Class unloading; exact independently compiled source templates',old_Class_Code_and_static_IDs_preserved=True,source_only=True,compiled=False,linked=False,new_template_defined=False,
        **(dict(definition_profile=profile)if generic else{}))


INJECTED_METHODS=(
    ('invoke_V','(Ljava/lang/invoke/MethodHandle;[Ljava/lang/Object;)Ljava/lang/Object;',bytes.fromhex('2a2bb6000cb0')),
    ('reflect_invoke_V','(Ljava/lang/invoke/MethodHandle;Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;',bytes.fromhex('2a2b2cb60011b0')),
)


def injected_definition(parent,capture,source,ir_api=None,frame_api=None):
    """Validate a captured BindCaller domain, preserving raw and defined names.

    The source receipt carries immutable archive/Class inputs and the observed
    canonical host domain. Captured oop values are compared only in the capture;
    they never become namespace data or runtime pointer constants.
    """
    require(source is not None,'Explicit injected-invoker definition source required')
    proof=read(source);request=read(capture)
    require(proof['schema']=='source_bound_injected_invoker_definition_v1' and proof['verified']is True and
        proof['parent_build']==parent==request['parent_build'] and proof['capture']==capture and
        proof['class_file']==request['classfile'],'Injected-invoker source/capture/parent identity differs')
    blob=checked(request['classfile']).read_bytes()
    I=ir_api or _module('injected_namespace_IR','verify-translation-ir.py')
    F=frame_api or _module('injected_namespace_frames','verify-batch-frames.py')
    raw=I.Source(blob);owner,methods=F.original_methods(blob);host=proof['host'];host_blob=checked(host['class_file']).read_bytes();original=I.Source(host_blob)
    require(hashlib.sha256(host_blob).hexdigest()==host['source_sha256'] and original.name==host['name'],
            'Original lookup Class identity differs')
    archive_ref=host['archive'];archive=Path(archive_ref['path']);actual=artifact(archive)
    require(all(actual['digest'][k]==archive_ref['digest'][k]for k in('size','sha256')),'Original lookup archive identity differs')
    if 'sha1'in archive_ref['digest']:
        require(hashlib.sha1(archive.read_bytes()).hexdigest()==archive_ref['digest']['sha1'],'Original lookup archive SHA1 differs')
    import zipfile
    with zipfile.ZipFile(archive)as z:require(z.read(host['jar_entry'])==host_blob,'Original lookup archive entry differs')
    nest=[payload for name,payload in original.attrs if name=='NestHost']
    require(len(nest)<=1,'Duplicate original NestHost attribute')
    nest_name=original.class_name(int.from_bytes(nest[0],'big'))if nest else original.name
    require(host['nest_host_name']==nest_name and type(host['nest_host_type_id'])is int and
            (nest or host['nest_host_type_id']==host['type_id']),'Effective lookup nest differs')
    require(raw.name==owner==proof['raw_class_name']=='InjectedInvoker' and raw.access==0x22 and
            raw.parent=='java/lang/Object' and not raw.fields and not raw.interfaces and not raw.attrs and
            blob[:8]==bytes.fromhex('cafebabe00000041'),'Exact injected-invoker Class declaration required')
    require(len(methods)==2 and len(raw.methods)==2,'Two original injected-invoker methods required')
    for m,frame,(name,desc,code)in zip(raw.methods,methods,INJECTED_METHODS):
        actual=raw.code(m)
        require((m['name'],m['descriptor'],m['access'])==(name,desc,8) and actual is not None and
                actual['bytes']==code and not frame['annotations'],'Exact injected-invoker Code/annotation domain required')
    lookup=request['lookup_class'];name=host['name']+'$$InjectedInvoker'
    require(proof['requested_binary_name']==request['name']['text']==name and
            lookup['represented_type_id']==host['type_id'] and lookup['loader_index']==host['loader']>0 and
            lookup['module_index']==host['module']>0,'Actual injected-invoker host/name/domain differs')
    require(request['offset']==0 and request['length']==len(blob) and request['initialize']==proof['initialize']==1 and
            request['definition_flags']==proof['definition_flags']==3 and
            request['class_data']['oop']==lookup['oop']!=0 and request['class_data']['type_id']==4484 and
            request['loader_argument']['oop']!=0 and request['protection_domain']['oop']!=0,
            'Exact nestmate-hidden canonical-ClassData/app-domain request required')
    return proof,request,raw,methods,F


def _reserve_injected(parent,previous,capture,capacity,source,ir_api,frame_api):
    require(type(capacity)is int and 1<=capacity<=4096,'Bounded positive identity reservation required')
    proof,request,raw,methods,F=injected_definition(parent,capture,source,ir_api,frame_api)
    old=read(previous);build=read(parent);metadata=read(build['metadata_candidate'])
    require(build['linked'] and metadata['derived_namespace']==previous,'Previous namespace must belong to the actual linked parent')
    prior=copy.deepcopy(old.get('all_slots',old['slots']));templates=copy.deepcopy(old['templates']);host=proof['host']
    require(0<len(templates)<64 and [t['index']for t in templates]==list(range(len(templates))),'Contiguous explicit template directory required')
    key=dict(class_file_sha256=request['classfile']['digest']['sha256'],lookup_type=host['type_id'],defined_name=proof['requested_binary_name'],
             loader=host['loader'],module=host['module'],flags=3)
    require(not any(t.get('definition_key')==key for t in templates),'This exact injected-invoker template domain already exists')
    for s in prior:
        require(s['template_index']<len(templates) and s['source_sha256']==templates[s['template_index']]['class_file']['digest']['sha256'],
                'Prior slot/template identity differs')
    base=old['definition_type_base'];ot,om,of=(old[k]for k in('type_capacity','method_capacity','field_capacity'))
    require([s['type_id']for s in prior]==list(range(base,ot)) and len(prior)+capacity<=4096,'Complete bounded prior hidden suffix required')
    require(max(m['id']for s in prior for m in s['methods'])+1==om and
            max(f['id']for s in prior for f in declared_fields(s))+1==of,'Prior method/field cursors differ')
    prefix=old.get('base_prefix')or old.get('prefix');require(prefix is not None,'Explicit original source prefix required');checked(prefix)
    slots=[]
    for i in range(capacity):
        typ=ot+i;rows=[]
        for j,m in enumerate(methods):
            code=raw.code(raw.methods[j])
            rows.append(dict(id=om+2*i+j,class_id=typ,ordinal=j,name=m['name'],descriptor=m['descriptor'],access=m['access'],
                code_length=len(code['bytes']),code_sha256=hashlib.sha256(code['bytes']).hexdigest(),frame_flags=F.flags(raw.name,m,True,True,False)))
        slots.append(dict(type_id=typ,class_id=typ,class_mirror=dict(component=None,flags=2,loader=host['loader'],major=65,module=host['module'],
            raw_access=34,superclass=4591,type_id=typ),runtime_class_name=proof['requested_binary_name'].replace('/','.')+'/0x'+format(typ,'016x'),
            methods=rows,fields=[],initializer=None,source_sha256=request['classfile']['digest']['sha256'],layout=dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]),
            template_index=len(templates),class_file=request['classfile'],raw_class_name=raw.name,defined_name=proof['requested_binary_name'],
            definition_profile='caller-sensitive-injected-invoker',lookup_type=host['type_id'],effective_nest_host=host['nest_host_type_id'],
            access_domain_alias=host['type_id'],definition_source=source))
    oldrows,oldnames=_dimensions(metadata,old)
    require(max(ot+capacity,om+2*capacity,of)<2**32,'Namespace exceeds native uint32 fields')
    return dict(schema=2,scope='independent identities appended for one actual captured Classfile; prior Code and identities preserved',
        parent=parent,old_namespace=previous,base_prefix=prefix,capture=capture,class_file=request['classfile'],flags=3,initialize=1,lookup_type=host['type_id'],
        old_type_capacity=ot,type_capacity=ot+capacity,old_method_capacity=om,method_capacity=om+2*capacity,old_field_capacity=of,field_capacity=of,
        old_name_units=oldnames,name_units=oldnames,pages=(of+1023)//1024,old_runtime_rows=oldrows,runtime_rows=oldrows+capacity,
        definition_type_base=base,definition_capacity=len(prior)+capacity,slots=slots,all_slots=prior+slots,
        templates=templates+[dict(index=len(templates),class_file=request['classfile'],definition_profile='caller-sensitive-injected-invoker',
            definition_key=key,raw_class_name=raw.name,defined_name=proof['requested_binary_name'],definition_source=source)],
        additional_definition_root_cells=0,total_definition_root_cells=2*sum('static_field'in s for s in prior),
        definition_source=source,raw_class_name=raw.name,defined_name=proof['requested_binary_name'],definition_profile='caller-sensitive-injected-invoker',
        profile='fixed image/no Class unloading; exact independently compiled source templates',old_Class_Code_and_static_IDs_preserved=True,
        source_only=True,compiled=False,linked=False,new_template_defined=False)


def main(args):
    root=Path(__file__).resolve().parents[1];output=args.output.resolve()
    require(any(output.is_relative_to(root/name)for name in ('.boom','target','dist')),'Generated namespace must stay in an ignored project output directory')
    require(not output.exists(),'Fresh output required')
    refs=[artifact(p)for p in (args.parent,args.previous,args.capture)]
    definition_source=artifact(args.definition_source)if args.definition_source else None
    value=reserve_namespace(*refs,capacity_per_template=args.capacity_per_template,profile=args.profile,definition_source=definition_source)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x',encoding='utf-8',newline='\n')as stream:json.dump(value,stream,indent=2);stream.write('\n')
    for ref in refs:checked(ref)
    checked(value['class_file']);checked(value['base_prefix'])
    print(json.dumps(dict(reserved=True,namespace=artifact(output))))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('parent','previous','capture','output'):p.add_argument('--'+key,type=Path,required=True)
    p.add_argument('--capacity-per-template',type=int,default=8)
    p.add_argument('--profile',choices=('lambdaform-mh','lambdaform-dmh-static','lambdaform-dmh-special','lambdaform-mh-delegate','lambdaform-mh-static-entry','caller-sensitive-injected-invoker','caller-captured-reference-lambda'),default='lambdaform-mh')
    p.add_argument('--definition-source',type=Path,help='Explicit source/capture/lookup proof for the injected-invoker profile')
    main(p.parse_args())
