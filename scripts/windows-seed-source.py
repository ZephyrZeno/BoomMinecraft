"""Source-qualify the original Windows seed native and generate its ASM adapter.

This explicitly adapts OpenJDK's legacy CryptoAPI seeder to Windows CNG. It
preserves the byte-array output and boolean failure contract; it does not claim
identical CSP key-container effects or identical random byte sequences.
"""
from pathlib import Path
import importlib.util,hashlib,re
ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('windows_seed_original_source','original-source-delta.py')
I=load('windows_seed_Class_parser','verify-translation-ir.py')
R=load('windows_seed_native_frames','verify-batch-frames.py')
Z=load('windows_seed_diagnostic_retirement','original-diagnostic-retirement-source.py')
require=A.require
KERNEL=ROOT/'native/providers/windows_seed.asm.inc'
HEAP_SHA256='ba4acbc5168484e757b03dec0f724e3ef0a847e5ea60092592c72a8adc353818'
REFERENCE_C_SHA256='40c48c35a05575a88937997704da198384292597a05941497c82e18b35bd5762'
REFERENCE_JAVA_SHA256='fca46703e5a68a2ae022c26f191bc73400a26f1c2565d824ff2c4ae0cd042e81'
REFERENCE_BASE='https://github.com/openjdk/jdk21u/blob/jdk-21.0.9%2B10/src/java.base/windows/'

def qualify(summary,host,uid,selection,trace_source,diagnostics,reference_c,reference_java):
    require(host['name']=='sun/security/provider/NativeSeedGenerator'and host['origin']['loader']=='bootstrap'
        and host['origin']['source_id']=='jdk:java.base'and host['origin']['java_class_major']==65
        and not host['origin'].get('generated'),'Original Java21 bootstrap NativeSeedGenerator required')
    data,inputs=A.original_class(summary,host);raw=I.Source(data)
    require(uid in host['method_ids']and len(host['method_ids'])==len(raw.methods),'Exact original method UID required')
    method=raw.methods[host['method_ids'].index(uid)]
    require((method['name'],method['descriptor'],method['access'])==('nativeGenerateSeed','([B)Z',0x10a)
        and raw.code(method)is None,'Exact private static native declaration without Java Code required')
    require(str(uid)not in selection['selected_methods']and all(str(uid)not in selection[key]for key in A.MAPS if 'native'in key.lower()),'Genuinely unprovided native declaration required')
    states=[r for r in selection['selected_classes']if r['class_id']==host['id']]
    require(len(states)==1 and states[0]['source_sha256']==host['origin']['sha256'],'Actual selected declaring Class state required')
    trace='boom_trace_method'+str(uid)+f' DWORD {uid},32\n QWORD OFFSET boom_t{host["id"]}\n DWORD 0,{host["id"]}\n QWORD 0\n'
    require(trace_source.count(trace)==1,'Complete current original native Trace row required')
    name='boom_m'+str(uid);matches=[m for m in Z.STUB.finditer(diagnostics)if m[1]==name]
    require(len(matches)==1,'Unique canonical native diagnostic entry required')
    row=int(matches[0][2]);record=f'boom_diagnostic_row{row} DWORD {row},2,{host["id"]},{uid},'
    require(diagnostics.count(record)==1,'Actual native diagnostic must retain original identity and category')
    require(A.artifact(ROOT/'native/runtime/heap.asm')['digest']['sha256']==HEAP_SHA256,'Frozen nonmoving heap ABI required')
    require(A.artifact(reference_c)['digest']['sha256']==REFERENCE_C_SHA256 and A.artifact(reference_java)['digest']['sha256']==REFERENCE_JAVA_SHA256,'Pinned upstream Java21 Windows native references required')
    native=dict(method=uid,class_id=host['id'],class_sha256=host['origin']['sha256'],loader='bootstrap',source_id='jdk:java.base',owner=host['name'],name=method['name'],descriptor=method['descriptor'],access=method['access'],operation=0)
    return dict(verified=True,rule='original_windows_seed_CNG_v1',native=native,diagnostic_symbol=name,diagnostic_row=row,trace_row=trace,original_native_has_Java_Code=False,reference_C=A.artifact(reference_c),reference_Java=A.artifact(reference_java),reference_C_url=REFERENCE_BASE+'native/libjava/WinCAPISeedGenerator.c',reference_Java_url=REFERENCE_BASE+'classes/sun/security/provider/NativeSeedGenerator.java',OS_API='BCryptGenRandom(NULL, exact_byte_array_payload, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG)',CNG_adaptation_not_identical_CSP_side_effects=True,no_persistent_key_container=True,heap_lifetime='Normal nonmoving heap lock held from membership validation through synchronous CNG return',inputs=[*inputs,A.artifact(ROOT/'native/runtime/heap.asm'),A.artifact(reference_c),A.artifact(reference_java),A.artifact(KERNEL),A.artifact(__file__),A.artifact(I.__file__),A.artifact(R.__file__),A.artifact(Z.__file__)],Source_only=True,Native_executed=False)

def assembly(proof):
    require(proof['verified']and proof['rule']=='original_windows_seed_CNG_v1','Qualified original Windows seed source required')
    m=proof['native'];uid,cid=m['method'],m['class_id'];pool='boom_windows_seed_pool'
    imports={'boom_heap_ptr':'QWORD','boom_trace_pool':'BYTE','boom_trace_method'+str(uid):'BYTE','boom_class'+str(cid):'BYTE','boom_class_ensure32':'PROC','boom_trace_enter':'PROC','boom_trace_leave':'PROC'}
    head='option casemap:none\n'+''.join('EXTERN '+k+':'+v+'\n'for k,v in sorted(imports.items()))
    data=f'.const\nALIGN 8\nPUBLIC {pool}\n{pool} DWORD 047455357h,1,64,0\n QWORD OFFSET boom_heap_ptr\n DWORD 264,32\n QWORD 0,0,0,0\n'
    adapter=R.native_adapter(uid,cid,pool,'boom_windows_seed_generate',0)
    return head+data+KERNEL.read_text(encoding='utf8')+'\nPUBLIC boom_m'+str(uid)+'\nPUBLIC boom_m'+str(uid)+'_native\n'+adapter+'\nEND\n'
