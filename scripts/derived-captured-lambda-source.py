"""Source authority for captured, strong hidden reference lambdas.

This bounded domain admits real instance fields and a real constructor. It does
not compile Code, resolve constructor MemberNames, allocate an instance or claim
class unloading. The older LF and injected-invoker domains remain independent.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import zipfile

PROFILE='caller-captured-reference-lambda'
SCHEMA='source_bound_captured_reference_lambda_definition_v1'


def require(ok,message):
    if not ok:raise ValueError(message)


def module(name,file):
    s=importlib.util.spec_from_file_location(name,Path(__file__).with_name(file))
    m=importlib.util.module_from_spec(s);sys.modules[name]=m;s.loader.exec_module(m);return m


def field_count(slot):
    return len(slot['fields'])if slot.get('definition_profile')==PROFILE else int('static_field'in slot)


def definition(parent,capture,source,*,namespace_api=None,ir_api=None,frame_api=None):
    """Validate immutable raw bytes, original host/interface and captured domain."""
    N=namespace_api or module('captured_source_namespace','derived-class-namespace-source.py')
    I=ir_api or module('captured_source_IR','verify-translation-ir.py')
    F=frame_api or module('captured_source_Frames','verify-batch-frames.py')
    M=module('captured_source_descriptors','normal-methods-source.py')
    require(source is not None,'Explicit captured-lambda definition source required')
    proof=N.read(source);request=N.read(capture)
    require(proof.get('schema')==SCHEMA and proof.get('verified')is True and
            proof['parent_build']==parent==request['parent_build'] and proof['capture']==capture and
            proof['class_file']==request['classfile'],'Captured-lambda source/parent/request identity differs')
    blob=N.checked(proof['class_file']).read_bytes();raw=I.Source(blob);owner,methods=F.original_methods(blob)
    host=proof['host'];host_blob=N.checked(host['class_file']).read_bytes();original=I.Source(host_blob)
    require(hashlib.sha256(host_blob).hexdigest()==host['source_sha256'] and original.name==host['name'],
            'Original captured-lambda lookup Class identity differs')
    archive=Path(host['archive']['path']);a=N.artifact(archive)
    require(all(a['digest'][k]==host['archive']['digest'][k]for k in('size','sha256')),'Original lookup archive differs')
    with zipfile.ZipFile(archive)as z:require(z.read(host['jar_entry'])==host_blob,'Original lookup archive entry differs')
    nest=[v for k,v in original.attrs if k=='NestHost'];require(len(nest)<=1,'Duplicate original NestHost')
    nest_name=original.class_name(int.from_bytes(nest[0],'big'))if nest else original.name
    require(host['nest_host_name']==nest_name and type(host['nest_host_type_id'])is int and
            (nest or host['nest_host_type_id']==host['type_id']),'Captured-lambda effective nest differs')
    require(blob[:8]==bytes.fromhex('cafebabe00000041') and owner==raw.name==proof['raw_class_name']==proof['requested_binary_name'] and
            raw.name==host['name']+'$$Lambda' and raw.access==0x1030 and raw.parent=='java/lang/Object' and not raw.attrs,
            'Original final synthetic captured-lambda declaration/name differs')
    require(len(raw.interfaces)==1 and len(proof['interfaces'])==1,'One source-proven captured-lambda interface required')
    interface=proof['interfaces'][0];ib=N.checked(interface['class_file']).read_bytes();it=I.Source(ib)
    require(it.name==raw.interfaces[0]==interface['name'] and it.access&0x601==0x601 and
            not it.interfaces and not it.fields and len(it.methods)==1,'Simple original functional interface required')
    sam=it.methods[0]
    require(sam['access']==0x401 and it.code(sam)is None and sam['name']not in('<init>','<clinit>'),
            'Original functional abstract method required')
    require(1<=len(raw.fields)<=16 and all(f['access']==0x12 and f['constant_value']is None and
            f['descriptor'].startswith(('L','['))for f in raw.fields),'Private final reference captures required')
    require(len({f['name']for f in raw.fields})==len(raw.fields) and
            all(f['name'] and not any(c in f['name']for c in '.;[/<>\0')for f in raw.fields),'Distinct original capture field names required')
    ctor_desc='('+''.join(f['descriptor']for f in raw.fields)+')V'
    require(len(methods)==len(raw.methods)==2 and
            [(m['name'],m['descriptor'],m['access'])for m in methods]==[
              ('<init>',ctor_desc,2),(sam['name'],sam['descriptor'],1)],'Original private constructor and public SAM order required')
    args,ret=M.descriptor_types(sam['descriptor'])
    require(not args and ret.startswith(('L','[')),'Current captured domain requires zero-argument reference-return SAM')
    require(all(raw.code(m)is not None and not f['annotations']for m,f in zip(raw.methods,methods)),
            'Real original Code without privileged method annotations required')
    require(all([name for name,_ in m['attrs']]==['Code']for m in raw.methods),
            'Current captured constructor/SAM domain has Code-only method attributes')
    ids=proof['type_ids'];require(isinstance(ids,dict)and all(type(v)is int and 0<=v<2**32 for v in ids.values()),'Explicit source-bound type IDs required')
    needed={'Ljava/lang/Object;','V','L'+it.name+';',ret}|{f['descriptor']for f in raw.fields}
    require(needed<=set(ids),'Every original signature/interface type must have a source identity')
    require(ids['L'+it.name+';']==interface['type_id'],'Interface type identity differs')
    with zipfile.ZipFile(N.checked(proof['runtime_type_index']))as z,z.open('types.jsonl')as stream:
        found={};host_seen=False
        for line in stream:
            t=json.loads(line)
            if t['id']==host['type_id']:
                require(t['name']==host['name']and t['source_sha256']==host['source_sha256'],
                        'Original runtime type ID/host Class source differs')
                host_seen=True
            for desc,id_ in ids.items():
                if t['id']!=id_:continue
                name=desc[1:-1]if desc.startswith('L')and desc.endswith(';')else desc
                require(t['name']==name and t['defining_loader']=='bootstrap','Captured signature loader/type identity differs')
                found[desc]=t
        require(set(found)==set(ids)and host_seen,'Unprovided original signature or host type')
        require(found['L'+it.name+';']['source_sha256']==hashlib.sha256(ib).hexdigest(),
                'Original runtime interface Class source differs')
    lookup=request['lookup_class']
    require(request['offset']==0 and request['length']==len(blob) and 0<len(blob)<=1048576 and
            request['definition_flags']==proof['definition_flags']==7 and request['initialize']==proof['initialize']==1 and
            request['name']['text']==proof['requested_binary_name'] and request['class_data']['oop']==0 and
            lookup['represented_type_id']==host['type_id'] and lookup['loader_index']==host['loader']>0 and
            lookup['module_index']==host['module']>0 and request['loader_argument']['oop']!=0 and request['protection_domain']['oop']!=0,
            'Exact strong hidden nestmate/null-ClassData application definition required')
    return proof,request,raw,methods,F


def reserve(parent,previous,capture,capacity,source,*,namespace_api,ir_api=None,frame_api=None):
    N=namespace_api;require(type(capacity)is int and 1<=capacity<=4096,'Bounded positive identity reservation required')
    proof,request,raw,methods,F=definition(parent,capture,source,namespace_api=N,ir_api=ir_api,frame_api=frame_api)
    old=N.read(previous);build=N.read(parent);metadata=N.read(build['metadata_candidate'])
    require(build['linked']and metadata['derived_namespace']==previous,'Previous namespace must belong to the actual parent')
    prior=copy.deepcopy(old.get('all_slots',old['slots']));templates=copy.deepcopy(old['templates']);host=proof['host'];ids=proof['type_ids']
    require(0<len(templates)<64 and [t['index']for t in templates]==list(range(len(templates))),'Contiguous explicit template directory required')
    key=dict(class_file_sha256=request['classfile']['digest']['sha256'],lookup_type=host['type_id'],defined_name=proof['requested_binary_name'],
             loader=host['loader'],module=host['module'],flags=7)
    require(not any(t.get('definition_key')==key for t in templates),'Exact captured-lambda template domain already exists')
    for s in prior:require(s['template_index']<len(templates)and s['source_sha256']==templates[s['template_index']]['class_file']['digest']['sha256'],'Prior template identity differs')
    base=old['definition_type_base'];ot,om,of=(old[k]for k in('type_capacity','method_capacity','field_capacity'))
    require([s['type_id']for s in prior]==list(range(base,ot))and len(prior)+capacity<=4096,'Complete bounded prior definition suffix required')
    prior_fields=[f for s in prior for f in(s['fields']if s.get('definition_profile')==PROFILE else[s['static_field']]if 'static_field'in s else[])]
    require(max(m['id']for s in prior for m in s['methods'])+1==om and max(f['id']for f in prior_fields)+1==of,'Prior method/field cursor differs')
    prefix=old.get('base_prefix')or old.get('prefix');require(prefix is not None,'Explicit original prefix required');N.checked(prefix)
    slots=[];nf=len(raw.fields)
    for i in range(capacity):
        typ=ot+i;fields=[dict(id=of+nf*i+j,class_id=typ,index=j,name=f['name'],descriptor=f['descriptor'],access=f['access'],
                 offset=8*j,storage_bytes=8,width=8,reference=True)for j,f in enumerate(raw.fields)]
        ms=[]
        for j,m in enumerate(methods):
            code=raw.code(raw.methods[j]);ms.append(dict(id=om+2*i+j,class_id=typ,ordinal=j,name=m['name'],descriptor=m['descriptor'],access=m['access'],
                code_length=len(code['bytes']),code_sha256=hashlib.sha256(code['bytes']).hexdigest(),frame_flags=F.flags(raw.name,m,True,True,False)))
        slots.append(dict(type_id=typ,class_id=typ,class_mirror=dict(component=None,flags=2,loader=host['loader'],major=65,module=host['module'],
            raw_access=raw.access,superclass=ids['Ljava/lang/Object;'],type_id=typ),runtime_class_name=raw.name.replace('/','.')+'/0x'+format(typ,'016x'),
            methods=ms,fields=fields,initializer=None,source_sha256=request['classfile']['digest']['sha256'],
            layout=dict(abi=2,payload_bytes=8*nf,reference_prefix=nf,fields=copy.deepcopy(fields)),
            type=dict(kind=1,parent_component=ids['Ljava/lang/Object;'],ancestors=sorted([ids['Ljava/lang/Object;'],proof['interfaces'][0]['type_id']])),
            template_index=len(templates),class_file=request['classfile'],raw_class_name=raw.name,defined_name=raw.name,
            definition_profile=PROFILE,lookup_type=host['type_id'],effective_nest_host=host['nest_host_type_id'],
            access_domain_alias=host['type_id'],definition_source=source))
    oldrows,oldnames=N._dimensions(metadata,old);newfc=of+nf*capacity
    require(max(ot+capacity,om+2*capacity,newfc)<2**32,'Namespace exceeds uint32')
    return dict(schema=2,scope='independent identities appended for one actual captured Classfile; prior Code and identities preserved',
        parent=parent,old_namespace=previous,base_prefix=prefix,capture=capture,class_file=request['classfile'],flags=7,initialize=1,lookup_type=host['type_id'],
        old_type_capacity=ot,type_capacity=ot+capacity,old_method_capacity=om,method_capacity=om+2*capacity,old_field_capacity=of,field_capacity=newfc,
        old_name_units=oldnames,name_units=oldnames+capacity*sum(len(f['name'].encode('utf-16-le'))//2 for f in raw.fields),pages=(newfc+1023)//1024,
        old_runtime_rows=oldrows,runtime_rows=oldrows+capacity,definition_type_base=base,definition_capacity=len(prior)+capacity,slots=slots,all_slots=prior+slots,
        templates=templates+[dict(index=len(templates),class_file=request['classfile'],definition_profile=PROFILE,definition_key=key,
            raw_class_name=raw.name,defined_name=raw.name,definition_source=source)],additional_definition_root_cells=0,
        total_definition_root_cells=2*sum('static_field'in s for s in prior),definition_source=source,raw_class_name=raw.name,defined_name=raw.name,
        definition_profile=PROFILE,profile='fixed image/no Class unloading; exact independently compiled source templates',
        old_Class_Code_and_static_IDs_preserved=True,source_only=True,compiled=False,linked=False,new_template_defined=False)
