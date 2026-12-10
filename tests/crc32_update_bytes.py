"""Real ASM CRC32 component checks on an explicit frozen assembly runtime.

Python supplies fixtures and an independent binascii oracle. The tested CRC,
array validation, allocation, and concurrency execute native assembly only.
This suite does not execute Java Code or establish complete game startup.
"""
import argparse
import binascii
import concurrent.futures
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import threading

ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

F=load('crc_native_source',ROOT/'scripts/crc32-update-bytes-source.py')
P=load('crc_native_component_tools',ROOT/'scripts/primitive-heap-span.py')

def check(value,message):
    if not value:raise ValueError(message)

def run(output,label,argv):
    with (output/(label+'.log')).open('xb') as log:
        r=subprocess.run(list(map(str,argv)),cwd=output,stdout=log,stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW,timeout=45)
    P.write(output/(label+'-status.json'),dict(argv=list(map(str,argv)),exit_code=r.returncode,CreateNoWindow=True))
    check(r.returncode==0,'Inspect '+str(output/(label+'.log')))

def runtime_contract(runtime_file,components_file):
    # The current runtime is the sealed 89-object ASM runtime with one separately
    # source-qualified unwind replacement; its receipt is not a runtime.json.
    ref=P.artifact(components_file);m=P.read(P.checked(ref))
    check(m['verified'] and P.artifact(runtime_file)==m['runtime'] and m['runtime_objects']==89
        and m['retained_runtime_objects']==88 and m['changed_runtime_objects']==1
        and m['previous_entire_unwind_COFF_reproduced'] and m['actual_canonical_unwind_COFF_equal'],
        'Explicit current assembly runtime components required')
    for r in m['inputs']:P.checked(r)
    base=P.checked(m['previous_runtime']);meta_file=base.with_name('runtime.json');meta=P.read(meta_file)
    check(meta['implementation_language']=='x86-64 MASM assembly' and meta['sha256']==m['previous_runtime']['digest']['sha256']
        and all(meta[k] is False for k in ('java_runtime','rust_runtime','c_runtime')),
        'Sealed inherited pure-ASM runtime required')
    source_inputs=[]
    for group in ('sources','data_sources'):
        for relative,digest in meta[group].items():
            source=(ROOT/relative).resolve();check(source.is_relative_to(ROOT),'Runtime Source outside project')
            pin=P.artifact(source)
            if relative=='native/runtime/unwind.asm':
                check(pin in m['inputs'],'Current source-qualified unwind input required')
            else:check(pin['digest']['sha256']==digest,'Inherited runtime source changed: '+relative)
            source_inputs.append(pin)
    check(all(meta['sources'].get(path)==sha for path,sha in P.ABI_SOURCES.items()),'Known heap/array/object ABI required')
    unwind=P.read(P.checked(m['actual_unwind_PE']))
    check(unwind['verified'] and unwind['EXE']==m['runtime'],'Current unwind PE binding differs')
    image=P.pe(runtime_file)
    allowed={'kernel32.dll','kernelbase.dll','ntdll.dll','user32.dll','ws2_32.dll','bcrypt.dll','advapi32.dll','shell32.dll','ole32.dll'}
    check(image['dll'] and all(n in allowed or n.startswith('api-ms-win-') for n in image['imports']),
        'Runtime imports a foreign execution dependency')
    P.checked(m['runtime_import_library'])
    return dict(runtime=m['runtime'],import_library=m['runtime_import_library'],components=ref,
        inherited_metadata=P.artifact(meta_file),unwind_PE=m['actual_unwind_PE'],sources=source_inputs,
        known_heap_array_object_ABI=True,pure_ASM_source_and_inherited_delta=True)

def suite(runtime_file,dll_file):
    runtime=C.WinDLL(str(runtime_file));dll=C.WinDLL(str(dll_file))
    ptr=C.c_void_p;u64=C.c_uint64;u32=C.c_uint32;i64=C.c_int64
    def api(owner,name,args,result):
        fn=getattr(owner,name);fn.argtypes=args;fn.restype=result;return fn
    create=api(runtime,'boom_heap_create',[u64],ptr)
    destroy=api(runtime,'boom_heap_destroy',[ptr],u32)
    array=api(runtime,'boom_array_new',[ptr,C.c_int32,u32,ptr],ptr)
    alloc=api(runtime,'boom_heap_alloc',[ptr,u64,u32,u64],ptr)
    service=api(dll,F.SERVICE,[ptr,ptr,ptr,u32],i64)
    heap=create(16*1024*1024);check(heap,'Actual ASM heap allocation failed')
    heap_cell=ptr(heap)
    class Pool(C.Structure):
        _fields_=[('magic',u32),('version',u32),('bytes',u32),('flags',u32),('heap_cell',ptr),('reserved',u64)]
    pool=Pool(0x32424352,1,32,0,C.addressof(heap_cell),0)
    events=[]
    def new(data,kind=8,count=None):
        ctx=(u64*4)();p=array(heap,len(data) if count is None else count,kind,C.byref(ctx))
        check(p and list(ctx)==[0,0,0,0],'Actual ASM array creation failed')
        if data:C.memmove(p,data,len(data))
        return p
    def invoke(p,offset,length,seed=0,*,ctx=None,which_pool=None,operation=0,check_lock=True):
        ctx=(u64*4)(73<<32,(3<<32)|987,0,0x12345678) if ctx is None else ctx
        argv=(u64*4)(seed&0xffffffffffffffff,p or 0,offset&0xffffffffffffffff,length&0xffffffffffffffff)
        value=service(C.byref(ctx),C.byref(argv),C.byref(pool if which_pool is None else which_pool),operation)
        if check_lock:check(u32.from_address(heap+8).value==0,'Native heap lock leaked')
        return value,ctx
    def good(name,data,seed=0,offset=0,length=None):
        n=len(data)-offset if length is None else length;p=new(data);before=C.string_at(p,len(data))
        value,ctx=invoke(p,offset,n,seed)
        expected=binascii.crc32(data[offset:offset+n],seed&0xffffffff)
        check(value==C.c_int32(expected).value,name+': Java int CRC result differs')
        check(list(ctx)==[73<<32,(3<<32)|987,0,0x12345678],name+': successful Context changed')
        check(C.string_at(p,len(data))==before,name+': byte array changed')
        events.append(dict(case=name,bytes=n,seed=seed&0xffffffff,crc=expected));return p,value
    for name,data,expected in [('empty',b'',0),('standard',b'123456789',0xcbf43926),('abc',b'abc',0x352441c2)]:
        check(binascii.crc32(data)==expected,'Independent known-vector fixture differs')
        good(name,data)
    for seed in (0,1,0x7fffffff,0x80000000,0xffffffff,0x12345678):
        good('seeded_empty_'+str(seed),b'',seed)
        good('seeded_vector_'+str(seed),bytes(range(256)),seed)
    good('offset_and_short_span',b'prefix123456789suffix',0,6,9)
    good('one_past_zero_length',b'abcd',0x81234567,4,0)
    rng=random.Random(0x43524332)
    for length in (1,2,7,8,15,16,31,32,255,256,257,4095,4096,65536,131071):
        good('random_'+str(length),rng.randbytes(length),rng.getrandbits(32))
    data=rng.randbytes(4097);p=new(data);crc=0x13579bdf;at=0
    for width in (0,1,3,17,0,255,1024,2797):
        value,ctx=invoke(p,at,width,crc);check(ctx[0]>>32==73 and ctx[0]&0xffffffff==0,'Incremental Context failed')
        crc=value&0xffffffff;at+=width
    check(at==len(data) and crc==binascii.crc32(data,0x13579bdf),'Incremental partition CRC differs')
    events.append(dict(case='incremental_partitions',bytes=len(data),crc=crc))
    def bad(name,p,offset,length,**kwargs):
        value,ctx=invoke(p,offset,length,**kwargs)
        check(value==0 and (ctx[0]&0xffffffff)==7,name+': invalid ABI was accepted')
        check((ctx[0]>>32,ctx[1],ctx[2],ctx[3])==(73,(3<<32)|987,0,0x12345678),name+': first error overwrote Context origin')
        events.append(dict(case=name,kind=7))
    p=new(b'abcdefgh')
    for name,off,n in [('negative_offset',-1,1),('negative_length',0,-1),('past_end',7,2),
                       ('past_end_zero',9,0),('large_offset',0x7fffffff,0),('large_length',0,0x7fffffff)]:bad(name,p,off,n)
    for name,value in [('null_array',0),('invalid_low',1),('invalid_high',0xffffffffffffffff),('interior_byte',p+1)]:bad(name,value,0,0)
    foreign=C.create_string_buffer(40);bad('foreign_host_buffer',C.addressof(foreign),0,0)
    for kind in (4,5,6,7,9,10,11,12):bad('wrong_array_type_'+str(kind),new(b'',kind,count=4),0,0)
    # A self-consistent header inside real payload must not establish membership.
    block=new(bytes(128));fake=(u64*4).from_address(block)
    fake[0]=64;fake[1]=0xB00B0001;fake[2]=32;fake[3]=264
    bad('forged_aligned_interior',block+32,0,0)
    for field,value in [('magic',0),('version',2),('bytes',24),('flags',1),('reserved',1),('heap_cell',0)]:
        other=Pool.from_buffer_copy(pool);setattr(other,field,value);bad('invalid_pool_'+field,p,0,0,which_pool=other)
    bad('unsupported_operation',p,0,0,operation=1)
    for context in [(5|(73<<32),(3<<32)|987,0,0x12345678),(73<<32,(3<<32)|987,p,0x12345678)]:
        ctx=(u64*4)(*context);value,after=invoke(1,0,0,ctx=ctx)
        check(value==0 and list(after)==list(context),'Existing error/pending not preserved before invalid oop')
    events.append(dict(case='first_error_and_pending_preserved',variants=2))
    barrier=threading.Barrier(8)
    def worker(index):
        data=bytes((i+index)&255 for i in range(8192));p=new(data);seed=0x80000000+index;expected=binascii.crc32(data,seed)
        barrier.wait()
        for _ in range(128):
            value,ctx=invoke(p,0,len(data),seed,check_lock=False)
            check(value==C.c_int32(expected).value and list(ctx)==[73<<32,(3<<32)|987,0,0x12345678],
                'Concurrent private CRC/Context differed')
        return dict(worker=index,OS_thread=threading.get_native_id(),native_calls=128,crc=expected)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:workers=list(executor.map(worker,range(8)))
    check(len({w['OS_thread'] for w in workers})==8,'Eight distinct native OS threads required')
    check(u32.from_address(heap+8).value==0,'Heap lock leaked after all native workers joined')
    check(destroy(heap)==1,'Actual ASM heap destroy failed')
    return events,workers

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','runtime-components','assembler','linker','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();contract=runtime_contract(a.runtime,a.runtime_components);out=P.fresh(a.output)
    inputs=[P.artifact(x) for x in (Path(__file__),Path(F.__file__),F.KERNEL,P.KERNEL,a.assembler,a.linker)]
    source=out/'component.asm';source.write_text('option casemap:none\n'+F.service_assembly()+P.KERNEL.read_text('utf8')+'\nEND\n','utf8')
    objects=[]
    reader=P.coff_reader(ROOT)
    for name in ('actual','canonical'):
        target=out/(name+'.asm');shutil.copyfile(source,target);obj=out/(name+'.obj')
        run(out,'assemble-'+name,[a.assembler,'/nologo','/c','/Fo'+str(obj),target]);objects.append(obj)
    check(reader.normalized_coff(objects[0])==reader.normalized_coff(objects[1]),'Complete paired COFF differs')
    dll=out/'crc32.dll';rsp=out/'link.rsp'
    rsp.write_text('\n'.join(['/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT',
        '/HIGHENTROPYVA','/BREPRO','/OUT:"'+str(dll)+'"','"'+str(objects[0])+'"',
        '"'+str(P.checked(contract['import_library']))+'"','/EXPORT:'+F.SERVICE])+'\n','utf8')
    run(out,'link',[a.linker,'@'+str(rsp)])
    runtime_copy=out/'boom-runtime.dll';shutil.copyfile(P.checked(contract['runtime']),runtime_copy)
    image=P.pe(dll);check(set(image['exports'])=={F.SERVICE} and set(image['imports'])=={'boom-runtime.dll'},'Unexpected component execution dependency')
    check(set(image['imports']['boom-runtime.dll'])=={'boom_heap_contains'},'Unexpected runtime import')
    events,workers=suite(runtime_copy,dll)
    for row in inputs:P.checked(row)
    result=dict(verified=True,scope='actual_ASM_CRC32_service_component_only',inputs=inputs,runtime_contract=contract,
        actual_assembly=P.artifact(out/'actual.asm'),canonical_assembly=P.artifact(out/'canonical.asm'),
        actual_object=P.artifact(objects[0]),canonical_object=P.artifact(objects[1]),complete_COFF_equal=True,
        DLL=P.artifact(dll),runtime_copy=P.artifact(runtime_copy),PE=image,events=events,cases=len(events),
        workers=workers,concurrent_native_calls=sum(w['native_calls'] for w in workers),oracle='Python binascii, development comparison only',
        registered_in_game_graph=False,original_native_entry_frame_executed=False,full_game_ready=False)
    P.write(out/'verification.json',result)
    print(json.dumps(dict(verified=True,cases=len(events),concurrent_native_calls=1024,proof=P.artifact(out/'verification.json'))))

if __name__=='__main__':main()
