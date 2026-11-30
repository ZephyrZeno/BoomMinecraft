"""Source-bound JDK21 checkStackWalkModes projection, without stack walking.

The original Java ConstantValue entries, pinned Java source and VM enum must
agree. The three comparisons in the native bridge select the immutable32-byte
pool. No process state, managed object, Java Code or diagnostic complement is
modified by this producer.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[1]
OWNER='java/lang/StackStreamFactory'
POOL='boom_stack_walk_mode_check_pool'
SERVICE='boom_stack_walk_mode_check_service'
EXTERNAL='boom_stack_walk_mode_check_external'
MAGIC=0x434d5753
PARENT_SHA256='a5c56fd9d5fca5608930f26b478c47f1b307bed4df66c8e22acddd8fdeda23ad'
NATIVE_CLASS_SHA256='3528dc397dd90c737f428311914536758e15e9efcc839a02addbc225567217e2'
CALLER_CODE_SHA256='6764d92d6f6e08260527c6375e694ac02156b2b9aeec8fe89d867297c7cd661d'
PINS={
    'StackStreamFactory.c':'ab5b73ae22a85d0c1cc2fcfbaf0db038543ac00691c4a88eea70f80a36ab6af8',
    'StackStreamFactory.java':'b307a7184b3cb92c93e0705e53d2e8c9c6230227f263997bc87313b28447311a',
    'jvm.h':'fcdbd3c7cdbb927cca40a35dc57c6b04e9c1836886879c644a0fed163b392faa',
}
COMPARISONS=('FILL_CLASS_REFS_ONLY','SHOW_HIDDEN_FRAMES','FILL_LIVE_STACK_FRAMES')
MODE_VALUES=dict(FILL_CLASS_REFS_ONLY=2,GET_CALLER_CLASS=4,SHOW_HIDDEN_FRAMES=32,FILL_LIVE_STACK_FRAMES=256)
POLICY=dict(operation=0,raw_arguments_required=False,reference_arguments=0,managed_allocations=False,
    persistent_roots=[],Windows_imports=[],stack_walk_performed=False,original_Java_Code_changed=False,
    pool_pointer_must_equal_unique_global=True,existing_kind_or_pending_preserves_Context32=True,
    direct_service_and_native_leaf_pending_only_scope=True,
    standard_Java_Frame_pending_only_short_circuit_claimed=False,whole_StackWalker_admitted=False)


def require(value,message):
    if not value:raise ValueError(message)


def sha256(raw):return hashlib.sha256(raw).hexdigest()


def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb')as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=digest))


def checked(ref):
    actual=artifact(ref['path'])
    require(all(actual['digest'][k]==ref['digest'][k]for k in ('size','sha256')),'Explicit source artifact changed')
    return Path(ref['path'])


def project(class_row,raw_class,primary_sources,*,original_methods,source_reader,parent):
    """Pure original-source projection. ``primary_sources`` maps names to bytes."""
    require(isinstance(class_row,dict)and isinstance(raw_class,bytes),'Original Class record and bytes required')
    origin=class_row['origin'];digest=sha256(raw_class)
    require(class_row['id']==4662 and class_row['name']==OWNER and origin['loader']=='bootstrap'and
        origin['source_id']=='jdk:java.base'and not origin.get('generated'),'Original bootstrap java.base domain required')
    require(digest==origin['sha256']==NATIVE_CLASS_SHA256,'Locked original Class SHA differs')
    require(parent['digest']['sha256']==PARENT_SHA256 and parent['digest']['size']==12021 and
        isinstance(parent['path'],str),'Explicit actual363 parent receipt required')
    raw=source_reader(raw_class);owner,methods=original_methods(raw_class)
    require(raw.name==owner==OWNER and class_row['method_ids']==list(range(43002,43011))and
        len(methods)==len(raw.methods)==9,'Complete original Class method namespace required')
    require([{k:f[k]for k in ('name','descriptor','access')}for f in raw.fields]==class_row['fields'],
        'Complete original field inventory differs')
    native=methods[3];caller=methods[4]
    require((native['name'],native['descriptor'],native['access'],native['code'],native['annotations'])==
        ('checkStackWalkModes','()Z',0x10a,None,[]),'Original UID43005/slot3 private static native Code0 required')
    require((caller['name'],caller['descriptor'],caller['access'],caller['annotations'])==
        ('init','()Ljava/util/Set;',0x0a,[])and caller['code']is not None,'Original UID43006/slot4 direct caller required')
    code=raw.code(raw.methods[4])
    require(code is not None and code['bytes']==caller['code'][0]and len(code['bytes'])==53 and
        sha256(code['bytes'])==CALLER_CODE_SHA256 and code['bytes'][:3]==bytes.fromhex('b8001c')and
        raw.member(28)==dict(owner=OWNER,name='checkStackWalkModes',descriptor='()Z',interface=False),
        'Original init PC0 invokestatic CP28/complete Code differs')
    require(set(primary_sources)==set(PINS)and all(isinstance(v,bytes)for v in primary_sources.values()),
        'Exactly the original native, Java and VM-header primary sources are required')
    require(all(sha256(primary_sources[name])==digest for name,digest in PINS.items()),
        'Pinned primary source hash differs; transformed sources need a new binding')
    texts={name:raw.decode('utf8')for name,raw in primary_sources.items()}
    comparisons=re.findall(r'JVM_STACKWALK_(\w+)\s*==\s*java_lang_StackStreamFactory_(\w+)',texts['StackStreamFactory.c'])
    require(comparisons==[(name,name)for name in COMPARISONS],'Exact original native three-comparison conjunction required')
    constants={}
    for field in raw.fields:
        if field['descriptor']=='I'and field['constant_value']is not None:
            value=raw.symbol(field['constant_value'])
            require(set(value)=={'Int'}and field['access']&0x18==0x18,'Original static final int ConstantValue required')
            constants[field['name']]=value['Int']
    values=[]
    for name,expected in MODE_VALUES.items():
        java=re.findall(r'\bint\s+'+name+r'\s*=\s*(0x[\da-fA-F]+|\d+)\s*;',texts['StackStreamFactory.java'])
        header=re.findall(r'\bJVM_STACKWALK_'+name+r'\s*=\s*(0x[\da-fA-F]+|\d+)\s*[,}]',texts['jvm.h'])
        require(len(java)==len(header)==1 and constants.get(name)==int(java[0],0)==int(header[0],0)==expected,
            'Original Class/Java/VM mode constant differs: '+name)
        values.append(dict(name=name,Java_ConstantValue=constants[name],VM_enum=int(header[0],0),
            compared_by_native=name in COMPARISONS))
    model=dict(schema='original_StackStreamFactory_SWMC32_v1',parent=copy.deepcopy(parent),
        native=dict(method=43005,class_id=4662,declared_slot=3,owner=OWNER,name='checkStackWalkModes',
            descriptor='()Z',access=0x10a,class_sha256=digest,code_sha256=None,annotations=[],Frame_flags=32,operation=0),
        caller=dict(method=43006,class_id=4662,declared_slot=4,name='init',descriptor='()Ljava/util/Set;',
            access=10,code_sha256=CALLER_CODE_SHA256,code_bytes=53,pc=0,constant_pool_index=28,opcode=184,target_method=43005),
        primary_sources=dict(PINS),all_Java_VM_mode_values=values,comparison_names=list(COMPARISONS),
        pool=dict(magic=MAGIC,ABI=1,bytes=32,operation=0,Java_constants=[MODE_VALUES[n]for n in COMPARISONS],reserved=0),
        symbols=dict(pool=POOL,service=SERVICE,external=EXTERNAL),policy=copy.deepcopy(POLICY))
    validate(model)
    return model


def validate(model):
    require(model['schema']=='original_StackStreamFactory_SWMC32_v1','Exact mode-check source model required')
    require(model['parent']['digest']['sha256']==PARENT_SHA256 and model['parent']['digest']['size']==12021,
        'Explicit actual363 source parent required')
    expected_native=dict(method=43005,class_id=4662,declared_slot=3,owner=OWNER,name='checkStackWalkModes',
        descriptor='()Z',access=0x10a,class_sha256=NATIVE_CLASS_SHA256,code_sha256=None,annotations=[],Frame_flags=32,operation=0)
    expected_caller=dict(method=43006,class_id=4662,declared_slot=4,name='init',descriptor='()Ljava/util/Set;',
        access=10,code_sha256=CALLER_CODE_SHA256,code_bytes=53,pc=0,constant_pool_index=28,opcode=184,target_method=43005)
    require(model['native']==expected_native and model['caller']==expected_caller,'Original native/direct caller binding differs')
    require(model['primary_sources']==PINS and model['comparison_names']==list(COMPARISONS)and
        model['all_Java_VM_mode_values']==[dict(name=n,Java_ConstantValue=v,VM_enum=v,compared_by_native=n in COMPARISONS)
            for n,v in MODE_VALUES.items()],'Exact source/VM constants and three-comparison scope required')
    require(model['pool']==dict(magic=MAGIC,ABI=1,bytes=32,operation=0,Java_constants=[2,32,256],reserved=0)and
        model['symbols']==dict(pool=POOL,service=SERVICE,external=EXTERNAL)and model['policy']==POLICY,
        'Exact standalone scalar-only SWMC32 policy required')


def data_assembly(model):
    validate(model)
    return ('option casemap:none\n.const\nALIGN 8\nPUBLIC '+POOL+'\n'+POOL+
        ' DWORD 0434D5753h,1,32,0\n DWORD 2,32,256,0\nEND\n')


def facade_assembly(model,native_adapter):
    validate(model)
    procedures={'boom_class_ensure32','boom_trace_enter','boom_trace_leave',SERVICE}
    data={POOL,'boom_trace_pool','boom_class4662','boom_trace_method43005'}
    text='option casemap:none\n'+''.join('EXTERN '+name+':'+('PROC'if name in procedures else'BYTE')+'\n'
        for name in sorted(procedures|data))
    text+='PUBLIC boom_m43005\nPUBLIC boom_m43005_native\nPUBLIC '+EXTERNAL+'\n'
    adapter=native_adapter(43005,4662,POOL,SERVICE,0)
    require(isinstance(adapter,str)and adapter.count('boom_m43005_native PROC\n')==1 and
        adapter.count('call boom_class_ensure32')==adapter.count('call boom_trace_enter')==adapter.count('call boom_trace_leave')==1 and
        ' lea rcx,boom_class4662\n'in adapter and
        ' lea r8,'+POOL+'\n mov r9d,0\n jmp '+SERVICE+'\n'in adapter,
        'Original declaring-Class initialization/native Frame/leaf tail required')
    alias=EXTERNAL+' LABEL BYTE\n'
    bound=adapter.replace('boom_m43005_native PROC\n','boom_m43005_native PROC\n'+alias)
    require(bound.replace(alias,'')==adapter,'Whole standard adapter source inverse differs')
    return text+bound+'\nEND\n'


def runtime_assembly(kernel):
    require(isinstance(kernel,str)and kernel.endswith('\n')and '\r'not in kernel and
        not re.search(r'^\s*END\b',kernel,re.M|re.I),'Canonical complete ASM provider fragment required')
    require(re.findall(r'^PUBLIC (\w+)$',kernel,re.M)==[SERVICE],'Only the scalar mode-check service may be exported')
    require(not re.search(r'^\s*\.(?:const|data|data\?|bss)\b',kernel,re.M|re.I)and
        not re.search(r'^\s*(?:call|jmp) boom_\w+',kernel,re.M),'No mutable state, Java/helper calls or walk machinery')
    externs=re.findall(r'^EXTERN (\w+):(\w+)$',kernel,re.M)
    require(externs in ([],[(POOL,'BYTE')]),'Only the unique readonly source pool may be imported')
    return 'option casemap:none\n'+(''if externs else'EXTERN '+POOL+':BYTE\n')+kernel+'\nEND\n'


def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value);return value


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('parent','class-row','class-file','primary-directory','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve()
    require(not out.exists()and any(out.is_relative_to(ROOT/n)for n in ('.boom','target','dist')),'Fresh ignored output required')
    parent=artifact(args.parent);parent_value=json.loads(checked(parent).read_text(encoding='utf8'))
    require(parent_value['linked']and parent_value['inputs_before_after_equal']and parent_value['objects']==363 and
        parent_value['original_game_started']is False,'Current closed actual363 source authority required')
    frames=load_module('stack_mode_check_original_Frame',ROOT/'scripts/verify-batch-frames.py')
    ir=load_module('stack_mode_check_original_Class',ROOT/'scripts/verify-translation-ir.py')
    primary={name:(args.primary_directory/name).read_bytes()for name in PINS}
    inputs={name:artifact(path)for name,path in dict(source_API=__file__,parent=args.parent,
        original_Class=args.class_file,original_Class_row=args.class_row,native_Frame_API=frames.__file__,
        original_Class_API=ir.__file__,**{name:args.primary_directory/name for name in PINS}).items()}
    model=project(json.loads(args.class_row.read_text()),args.class_file.read_bytes(),primary,
        original_methods=frames.original_methods,source_reader=ir.Source,parent=parent)
    units={'stack-walk-mode-check-data':data_assembly(model),
           'stack-walk-mode-check-native':facade_assembly(model,frames.native_adapter)}
    out.mkdir(parents=True)
    for role,text in units.items():(out/(role+'.asm')).write_text(text,encoding='utf8',newline='\n')
    (out/'model.json').write_text(json.dumps(model,indent=2)+'\n',encoding='utf8')
    for ref in inputs.values():checked(ref)
    proof=dict(verified=True,scope='Original scalar constant-check source binding only',inputs=inputs,
        native=model['native'],caller=model['caller'],constant_comparisons=model['all_Java_VM_mode_values'],
        units={role:artifact(out/(role+'.asm'))for role in units},inputs_before_after_equal=True,
        source_transforms_or_mods_require_new_hash_admission=True,diagnostic_complement_modified=False,
        original_Java_Code_preserved=True,full_StackWalker_admitted=False,
        ML_Native_LINK_Guest_Git_or_environment_read=False)
    (out/'source-verification.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(model=artifact(out/'model.json'),source_verification=artifact(out/'source-verification.json'))),flush=True)


if __name__=='__main__':main()
