"""Source-bind the original CRC32 byte-array native to its own ASM service.

Only this native declaration is implemented. The original Java wrapper/checks,
interface dispatch, other native methods, and every other diagnostic remain.
"""
from pathlib import Path
import hashlib
import importlib.util
import re

ROOT=Path(__file__).resolve().parents[1]

def load(name):
    s=importlib.util.spec_from_file_location('crc32_'+name,ROOT/'scripts'/(name+'.py'))
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

A=load('original-source-delta')
Z=load('original-diagnostic-retirement-source')
T=load('windows-timezone-source')
need=A.require
KERNEL=ROOT/'native/providers/crc32_update_bytes.asm.inc'
POOL='boom_crc32_update_bytes_pool'
SERVICE='boom_crc32_update_bytes_service'
REFERENCES={
    'CRC32.c':('https://raw.githubusercontent.com/openjdk/jdk/jdk-21%2B35/src/java.base/share/native/libzip/CRC32.c',
        'b3aaf11b405ba914a10450a3f4c1dc6aaf31ca5470ea3e9c79aeb7a5a1bbebdd'),
    'zlib-crc32.c':('https://raw.githubusercontent.com/madler/zlib/v1.2.13/crc32.c',
        'ec3ff0f97858b228513027a490e4330cbb23c6fbdd24d839902ffa89854f209c'),
}

def table():
    rows=[]
    for value in range(256):
        for _ in range(8):value=(value>>1)^(0xedb88320 if value&1 else 0)
        rows.append(value)
    return rows

def qualify(sources,selection,trace,diagnostics,references):
    need(set(references)==set(REFERENCES),'Exact immutable upstream CRC32 reference set required')
    inputs=[]
    for name,(_,digest) in REFERENCES.items():
        ref=references[name];A.checked(ref)
        need(ref['digest']['sha256']==digest,'Different original CRC32 semantics reference: '+name)
        inputs.append(ref)
    cls=sources.lookup('bootstrap','java/util/zip/CRC32')
    need(cls is not None and cls['origin']['source_id']=='jdk:java.base' and
        cls['origin']['loader']=='bootstrap' and cls['origin']['java_class_major']==65 and
        not cls['origin'].get('generated') and not cls['origin'].get('transformed'),
        'Untransformed original bootstrap Java21 CRC32 Class required')
    chosen=[r for r in selection['selected_classes'] if r['class_id']==cls['id']]
    need(len(chosen)==1 and chosen[0]['source_sha256']==cls['origin']['sha256'],
        'CRC32 Class must be in the actual original selection')
    raw=sources.raw(cls)
    need(raw.name==cls['name'] and len(raw.methods)==len(cls['method_ids']),'Whole original CRC32 method inventory required')
    methods=list(zip(cls['method_ids'],raw.methods))
    found=[(uid,m) for uid,m in methods if (m['name'],m['descriptor'])==('updateBytes0','(I[BII)I')]
    need(len(found)==1,'Unique original CRC32 native required')
    uid,m=found[0]
    need(m['access']==0x10a and raw.code(m) is None and str(uid) not in selection['selected_methods'],
        'Only an unimplemented private static native may be provided')
    trace_row=f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cls["id"]}\n DWORD 0,{cls["id"]}\n QWORD 0\n'
    need(trace.count(trace_row)==1,'Complete original native Trace32 row required')
    stops=[r for r in Z.STUB.finditer(diagnostics) if r[1]=='boom_m'+str(uid)]
    need(len(stops)==1,'Unique canonical original native diagnostic required')
    ident=int(stops[0][2])
    need(diagnostics.count(f'boom_diagnostic_row{ident} DWORD {ident},2,{cls["id"]},{uid},')==1,
        'Native diagnostic identity/category differs')
    wrappers=[]
    for name,descriptor in [('updateBytes','(I[BII)I'),('updateBytesCheck','([BII)V'),('update','([BII)V')]:
        rows=[(i,r) for i,r in methods if (r['name'],r['descriptor'])==(name,descriptor)]
        need(len(rows)==1,'Unique original CRC32 wrapper/check required')
        i,r=rows[0];code=raw.code(r);need(code is not None,'Original wrapper must retain Java Code')
        fact=dict(class_id=cls['id'],name=name,descriptor=descriptor,
            code_sha256=hashlib.sha256(code['bytes']).hexdigest(),source_sha256=cls['origin']['sha256'])
        need(selection['selected_methods'].get(str(i))==fact and
            'boom_m'+str(i) in selection['selected_function_sha256'],
            'Original CRC32 wrapper/check ASM Code must already be selected')
        wrappers.append(dict(method=i,**fact))
    _,backing=A.original_class(sources.summary,cls)
    inputs+=backing+[A.artifact(__file__),A.artifact(KERNEL),A.artifact(T.__file__),A.artifact(Z.__file__)]
    for ref in inputs:A.checked(ref)
    return dict(verified=True,rule='original_crc32_update_bytes_native_v1',
        method=uid,class_id=cls['id'],owner=cls['name'],name=m['name'],descriptor=m['descriptor'],access=m['access'],
        source_sha256=cls['origin']['sha256'],native_Code_absent=True,diagnostic_row=ident,trace_row=trace_row,
        wrappers=wrappers,polynomial=0xedb88320,byte_table=table(),upstream_references=references,
        reference_urls={name:v[0] for name,v in REFERENCES.items()},inputs=inputs,
        policy=dict(Java_argument_checks='retained original Java-to-ASM Code',byte_array_tag=264,
            array_ownership='existing primitive_heap_span exact live block and range check',
            GC='explicit quiescent nonmoving; no automatic collection during call',
            threads='per-call CRC registers and immutable table; no shared CRC state',
            invalid_native_ABI=7,other_natives='remain explicit diagnostics',new_persistent_roots=0),
        Source_only=True,Native_executed=False,full_game_ready=False)

def service_assembly():
    text='.const\nALIGN 16\ncrcb_byte_table LABEL DWORD\n'
    values=table()
    for i in range(0,256,8):text+=' DWORD '+','.join(f'0{x:08X}h' for x in values[i:i+8])+'\n'
    return text+KERNEL.read_text('utf8')+'\n'

def assembly(proof):
    need(proof['verified'] and proof['rule']=='original_crc32_update_bytes_native_v1' and proof['byte_table']==table(),
        'Qualified original CRC32 native Source required')
    frame=T.boundary(proof['method'],proof['class_id'],0)
    adapted=frame.replace(T.POOL,POOL).replace(T.SERVICE,SERVICE).replace('wtz_m','crcb_m')
    need(adapted.replace(POOL,T.POOL).replace(SERVICE,T.SERVICE).replace('crcb_m','wtz_m')==frame,
        'Complete original native entry-frame Source inverse required')
    text=f'.const\nALIGN 8\nPUBLIC {POOL}\n{POOL} DWORD 032424352h,1,32,0\n QWORD OFFSET boom_heap_ptr,0\n'
    text+=service_assembly()+adapted
    definitions=set(re.findall(r'(?m)^\s*(\w+) (?:PROC|LABEL|DWORD|QWORD|BYTE|WORD|EQU)\b',text))
    symbols=set(re.findall(r'\bboom_\w+\b',text));calls=set(re.findall(r'(?m)^\s*(?:call|jmp) (\w+)$',text))
    head='option casemap:none\n'+''.join('EXTERN '+name+':'+('PROC' if name in calls else
        'QWORD' if name=='boom_heap_ptr' else 'BYTE')+'\n' for name in sorted(symbols-definitions))
    return head+text+'\nEND\n'
