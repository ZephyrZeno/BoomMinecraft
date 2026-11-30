"""Pure source composition for original Reflection.areNestMates.

The service handles canonical class/interface mirrors with complete effective
nest metadata. It neither resolves missing nests nor implements the public
Class.isNestmateOf/getNestHost wrappers. Unknown nests fail closed rather than
being reported unrelated. Standard native Frames and Reflection initialization
remain in the separately rendered original native adapter.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
POOL='boom_class_nest_pool'
SERVICE='boom_class_nestmates_service'
EXTERNAL='boom_class_are_nestmates_external'
KERNEL=ROOT/'native/providers/class_nestmates.asm.inc'
ORIGINAL_HELPERS=ROOT/'native/providers/mhn_static_method_resolve.asm.inc'
MAGIC=0x54534e4a

def require(ok,message):
    if not ok:raise ValueError(message)

def project(class_row,raw_class,original_methods,*,source_epoch):
    """Lock the original native declaration and its stable prefix identities."""
    require(isinstance(raw_class,bytes) and isinstance(class_row,dict),'Original Class bytes/record required')
    require(class_row['id']==12445 and class_row['name']=='jdk/internal/reflect/Reflection' and
            class_row['origin']['loader']=='bootstrap' and class_row['origin']['source_id']=='jdk:java.base' and
            not class_row['origin'].get('generated'),'Original bootstrap Reflection Class identity required')
    sha=hashlib.sha256(raw_class).hexdigest()
    require(sha==class_row['origin']['sha256'],'Original Reflection Class SHA differs')
    owner,methods=original_methods(raw_class)
    ids=class_row['method_ids']
    require(owner==class_row['name'] and len(methods)==len(ids) and ids and
            all(type(v)is int and 0<=v<2**32 for v in ids) and
            ids==list(range(ids[0],ids[0]+len(ids))),'Complete original method namespace required')
    matches=[(slot,uid,m)for slot,(uid,m)in enumerate(zip(class_row['method_ids'],methods))
             if(m['name'],m['descriptor'])==('areNestMates','(Ljava/lang/Class;Ljava/lang/Class;)Z')]
    require(len(matches)==1,'One original areNestMates declaration required')
    slot,uid,m=matches[0]
    require(slot==21 and uid==117034 and m['access']==0x109 and m['code'] is None and m['annotations']==[],
            'Original native UID/declared slot/access/Code0 differs')
    require(type(source_epoch)is int and 0<source_epoch<2**64,'Explicit source epoch required')
    return dict(schema='original_areNestMates_JNST64_v1',source_epoch=source_epoch,
        native=dict(method=uid,class_id=12445,declared_slot=slot,owner=owner,class_sha256=sha,
            name=m['name'],descriptor=m['descriptor'],access=m['access'],code_sha256=None,operation=0),
        pool=dict(magic=MAGIC,ABI=1,bytes=64,Class_record_bytes=64),
        symbols=dict(pool=POOL,MHRM='boom_mhn_method_pool',JCLS='boom_java_class_pool',
            RTYP='boom_runtime_type_map',heap_cell='boom_heap_ptr',source_epoch_pool='boom_mhn_method_owner_pool'),
        complete_nest_status=1,unknown_nest_supported=False,InstanceKlass_kinds=[1,2],
        primitive_array_native_semantics_claimed=False,new_oop_roots=[],target_initialized=False)

def validate(model):
    require(model['schema']=='original_areNestMates_JNST64_v1' and
            type(model['source_epoch'])is int and 0<model['source_epoch']<2**64,'Source epoch/model required')
    n=model['native']
    require(all(n[k]==v for k,v in dict(method=117034,class_id=12445,declared_slot=21,
        owner='jdk/internal/reflect/Reflection',name='areNestMates',
        descriptor='(Ljava/lang/Class;Ljava/lang/Class;)Z',access=0x109,code_sha256=None,operation=0).items()),
        'Original static native declaration required')
    require(re.fullmatch('[0-9a-f]{64}',n['class_sha256'])is not None,'Original Class SHA required')
    require(model['pool']==dict(magic=MAGIC,ABI=1,bytes=64,Class_record_bytes=64) and
        model['symbols']==dict(pool=POOL,MHRM='boom_mhn_method_pool',JCLS='boom_java_class_pool',
            RTYP='boom_runtime_type_map',heap_cell='boom_heap_ptr',source_epoch_pool='boom_mhn_method_owner_pool') and
        model['complete_nest_status']==1 and model['unknown_nest_supported']is False and
        model['InstanceKlass_kinds']==[1,2] and model['primitive_array_native_semantics_claimed']is False and
        model['new_oop_roots']==[] and model['target_initialized']is False,'Exact bounded native/source domain required')

def render_rom(model):
    validate(model)
    return ('.const\nALIGN 8\nPUBLIC '+POOL+'\n'+POOL+' DWORD 054534E4Ah,1,64,64\n'
        ' QWORD OFFSET boom_mhn_method_pool,OFFSET boom_java_class_pool,OFFSET boom_runtime_type_map,OFFSET boom_heap_ptr\n'
        ' QWORD '+str(model['source_epoch'])+',0\n')

def shared_class_helper(source):
    require(isinstance(source,str)and '\r'not in source,'Canonical original helper source required')
    pattern=r'^mhmm_class_source_ok PROC PRIVATE\n.*?^mhmm_class_source_ok ENDP\n'
    found=list(re.finditer(pattern,source,re.M|re.S))
    require(len(found)==1,'One original private Class-domain helper required')
    original=found[0][0];local=original.replace('mhmm_','jnst_')
    require(local.replace('jnst_','mhmm_')==original,'Complete Class helper source inverse differs')
    return local,dict(original_name='mhmm_class_source_ok',local_name='jnst_class_source_ok',
        original_SHA256=hashlib.sha256(original.encode()).hexdigest(),local_SHA256=hashlib.sha256(local.encode()).hexdigest(),
        complete_source_inverse=True,old_private_helper_imported=False,
        registers='R13 MHRM; RDX canonical Class mirror; R8D represented TypeID; only volatile registers change')

def render_runtime(model,*,kernel=None,original_helpers=None):
    kernel=KERNEL.read_text(encoding='utf8')if kernel is None else kernel
    original_helpers=ORIGINAL_HELPERS.read_text(encoding='utf8')if original_helpers is None else original_helpers
    require(isinstance(kernel,str)and kernel.endswith('\n')and '\r'not in kernel and
        not re.search(r'^\s*(?:END|EXTERN)\b',kernel,re.M|re.I),'Complete standalone kernel fragment required')
    require(re.findall(r'^PUBLIC (\w+)$',kernel,re.M)==[EXTERNAL,SERVICE],'Only two nest-query entries may be public')
    helper,inverse=shared_class_helper(original_helpers)
    body=render_rom(model)+'\n.code\n'+helper+'\n'+kernel
    procedures=set(re.findall(r'^(\w+) PROC(?: PRIVATE)?(?: FRAME)?$',body,re.M))
    calls=set(re.findall(r'^\s*(?:call|jmp) (boom_\w+)\s*$',body,re.M))-procedures
    require(calls=={'boom_java_class_typeid'},'Pure query may import only canonical Class typeid')
    data=set(re.findall(r'\bboom_\w+\b',body))-procedures-calls-{POOL}
    require(data=={'boom_mhn_method_pool','boom_java_class_pool','boom_runtime_type_map',
        'boom_heap_ptr','boom_mhn_method_owner_pool'},'Exact metadata-only source globals required')
    assembly='option casemap:none\nEXTERN boom_java_class_typeid:PROC\n'
    assembly+=''.join('EXTERN '+name+':BYTE\n'for name in sorted(data))+body+'\nEND\n'
    return assembly,dict(shared_helper_source_inverse=inverse,additional_roots=[],represented_Class_initialized=False,
        heap_allocated=False,Java_callbacks=False,nest_or_Class_loading=False,
        source_nest_status_2_fallback_not_implemented=True,primitive_or_array_direct_native_domain_admitted=False)

def render_facade(model,native_adapter):
    validate(model);n=model['native'];uid,cid=n['method'],n['class_id']
    procs={'boom_class_ensure32','boom_trace_enter','boom_trace_leave',SERVICE}
    data={POOL,'boom_trace_pool','boom_class'+str(cid),'boom_trace_method'+str(uid)}
    text='option casemap:none\n'
    text+=''.join('EXTERN '+name+':'+('PROC'if name in procs else'BYTE')+'\n'for name in sorted(procs|data))
    text+='PUBLIC boom_m'+str(uid)+'\nPUBLIC boom_m'+str(uid)+'_native\n'
    adapter=native_adapter(uid,cid,POOL,SERVICE,0)
    require(isinstance(adapter,str)and 'boom_m117034_native PROC\n' in adapter and
        ' lea rcx,boom_class12445\n' in adapter and 'call boom_class_ensure32' in adapter,
        'Original normal native adapter with Reflection ensure required')
    return text+adapter+'\nEND\n'

def render(model,native_adapter,*,kernel=None,original_helpers=None):
    service,proof=render_runtime(model,kernel=kernel,original_helpers=original_helpers)
    facade=render_facade(model,native_adapter)
    return {'reflection-nestmates-service':service,'reflection-nestmates-native':facade},dict(native=model['native'],
        source_epoch=model['source_epoch'],kernel=proof,original_Frame32_Code0_preserved=True,
        normal_native_facade_ensures_declaring_Reflection_Class=True,service_ensures_represented_Classes=False)

def artifact(path):
    path=Path(path).resolve(strict=True);raw=path.read_bytes()
    return dict(path=str(path),digest=dict(size=len(raw),sha256=hashlib.sha256(raw).hexdigest()))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in('class-row','class-file','output'):p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--source-epoch',type=int,required=True);a=p.parse_args()
    out=a.output.resolve();require(not out.exists()and any(out.is_relative_to(ROOT/n)for n in('.boom','target','dist')),
        'Fresh ignored output required')
    s=importlib.util.spec_from_file_location('nestmates_original_frames',ROOT/'scripts/verify-batch-frames.py')
    f=importlib.util.module_from_spec(s);s.loader.exec_module(f)
    model=project(json.loads(a.class_row.read_text()),a.class_file.read_bytes(),f.original_methods,source_epoch=a.source_epoch)
    units,proof=render(model,f.native_adapter);out.mkdir(parents=True)
    for role,text in units.items():(out/(role+'.asm')).write_text(text,encoding='utf8',newline='\n')
    (out/'model.json').write_text(json.dumps(model,indent=2)+'\n',encoding='utf8')
    proof['inputs']={name:artifact(path)for name,path in dict(source_API=__file__,kernel=KERNEL,
        original_helper=ORIGINAL_HELPERS,original_Frame_API=f.__file__,class_row=a.class_row,class_file=a.class_file).items()}
    proof['units']={role:artifact(out/(role+'.asm'))for role in units}
    (out/'source-verification.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(model=artifact(out/'model.json'),source_verification=artifact(out/'source-verification.json'))),flush=True)

if __name__=='__main__':main()
