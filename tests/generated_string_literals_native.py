"""Exercise generated ldc cache glue with real ASM allocation/intern/GC.

Only the three strings in the supplied projection are exercised. The global
literal/name directories below are explicitly fixture metadata, not a game
image, a Class definition, a Java thread scheduler or a performance benchmark.
"""
import argparse
import ctypes as C
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import threading

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('generated_string_native_IO',ROOT/'scripts/original-source-delta.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)
Q,U,P=C.c_uint64,C.c_uint32,C.c_void_p
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')


class Context(C.Structure):
    _fields_=[('kind',U),('pc',U),('uid',U),('depth',U),('pending',Q),('opaque',Q)]


def need(condition,message):
    if not condition:raise AssertionError(message)


def fn(dll,name,result,*args):
    f=getattr(dll,name);f.restype=result;f.argtypes=args;return f


def main(args):
    out=args.output.resolve();need(out.is_relative_to(ROOT/'.boom')and not out.exists(),'Fresh ignored native fixture output required');out.mkdir()
    proof_ref=A.artifact(args.projection);proof=json.loads(A.checked(proof_ref).read_bytes());model=json.loads(A.checked(proof['model']).read_bytes());shape=model['source_layout'];unit=proof['unit']
    runtime_ref=A.artifact(args.runtime);runtime=C.WinDLL(str(A.checked(runtime_ref)));runs=[]
    def run(label,argv):
        path=out/(label+'.log')
        with path.open('xb')as log:r=subprocess.run(list(map(str,argv)),cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=90)
        runs.append(dict(command=list(map(str,argv)),exit_code=r.returncode,log=A.artifact(path),CreateNoWindow=True));need(r.returncode==0,label)
    exports=['boom_array_new','boom_object_new','boom_java_string_intern']
    definition=out/'runtime.def';definition.write_text('LIBRARY boom-runtime.dll\nEXPORTS\n'+'\n'.join(exports)+'\n',encoding='ascii')
    run('import-library',[TOOLS/'lib.exe','/nologo','/machine:x64','/def:'+str(definition),'/out:'+str(out/'runtime.lib')])
    literal_kernel=ROOT/'native/kernels/java_string_literals.inc';kernel=out/'literal-kernel.asm';kernel.write_text(literal_kernel.read_text(encoding='utf8')+'\nEND\n',encoding='utf8',newline='\n')
    run('literal-kernel',[TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(out/'literal-kernel.obj'),kernel])
    cid=shape['class_id'];offsets=','.join(str(shape[k])for k in('value_offset','coder_offset','hash_offset','hash_is_zero_offset'))
    fixture=f'''option casemap:none
.data?
ALIGN 8
PUBLIC fixture_empty_roots
fixture_empty_roots QWORD 2 DUP(?)
fixture_empty_state DWORD ?
ALIGN 8
PUBLIC fixture_intern_root
fixture_intern_root QWORD ?
.const
ALIGN 8
PUBLIC boom_layout{cid}
boom_layout{cid} DWORD 04F424A43h,2
 QWORD {shape['payload_bytes']}
 DWORD 1,4
fixture_empty_entry QWORD OFFSET fixture_empty_text
 DWORD 0,0
fixture_empty_text WORD 0
.data
ALIGN 8
PUBLIC boom_heap_ptr
boom_heap_ptr QWORD 0
fixture_empty_pool DWORD 04A534C50h,1,1,1
 QWORD OFFSET fixture_empty_entry,OFFSET fixture_empty_roots,OFFSET fixture_empty_state,OFFSET boom_layout{cid}
 DWORD {offsets}
 QWORD 0
 DWORD 0,0
fixture_name_pool DWORD 04A434E50h,1,0,0
 QWORD 0,OFFSET fixture_empty_pool,OFFSET boom_layout{cid},0,0,0
PUBLIC boom_java_string_intern_pool
boom_java_string_intern_pool DWORD 04A494E50h,1,0,0,0,0
 QWORD OFFSET boom_heap_ptr,OFFSET boom_layout{cid}
 DWORD {offsets}
 QWORD OFFSET fixture_empty_pool,OFFSET fixture_name_pool,OFFSET fixture_intern_root
 DWORD 32,1
 QWORD 0
END
'''
    source=out/'fixture.asm';source.write_text(fixture,encoding='utf8',newline='\n');run('fixture',[TOOLS/'ml64.exe','/nologo','/c','/Fo'+str(out/'fixture.obj'),source])
    sdk=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
    public=[r['label']for r in model['bindings']]+[model['root_symbol'],'boom_heap_ptr','boom_java_string_intern_pool','fixture_empty_roots','fixture_intern_root',f'boom_layout{cid}']
    results=[]
    for label,key in[('actual','object'),('canonical','canonical_object')]:
        dll_path=out/(label+'.dll')
        run('link-'+label,[TOOLS/'link.exe','/nologo','/dll','/noentry','/nodefaultlib','/out:'+str(dll_path),A.checked(unit[key]),out/'literal-kernel.obj',out/'fixture.obj',out/'runtime.lib',sdk/'kernel32.lib',sdk/'synchronization.lib',*['/export:'+p for p in public]])
        dll=C.WinDLL(str(dll_path));create=fn(runtime,'boom_heap_create',P,Q);destroy=fn(runtime,'boom_heap_destroy',U,P);heap=create(1<<20);need(heap,'Actual ASM heap allocation')
        def address(name):return C.addressof((C.c_ubyte*1).in_dll(dll,name))
        cases=[]
        try:
            Q.in_dll(dll,'boom_heap_ptr').value=heap
            getters=[fn(dll,r['label'],Q,P)for r in model['bindings']]
            dirty=Context(17,31,47,2,0,99);before=bytes(dirty);need(not getters[0](C.byref(dirty))and bytes(dirty)==before,'Pre-existing Context error survives')
            pending=Context(0,31,47,2,1234,99);before=bytes(pending);need(not getters[0](C.byref(pending))and bytes(pending)==before,'Pending Throwable survives')
            need(not getters[0](None),'NULL Context does not allocate');cases.append('NULL/error/pending Context guards')
            barrier=threading.Barrier(8)
            def worker(i):
                context=Context(0,100+i,200+i,0,0,0);unchanged=bytes(context);barrier.wait(timeout=30);values=[]
                for _ in range(32):
                    row=tuple(g(C.byref(context))for g in getters);need(all(row)and bytes(context)==unchanged,'Concurrent real ASM literal/intern Context');values.append(row)
                need(all(v==values[0]for v in values),'Stable per-value identity');return values[0]
            with ThreadPoolExecutor(max_workers=8)as pool:identities=list(pool.map(worker,range(8)))
            need(all(v==identities[0]for v in identities),'One canonical result per value across eight fixture threads')
            expected=identities[0];cases.append('8 fixture threads / 768 real ASM getter calls, not game multi-core performance')
            def string(oop):
                value=Q.from_address(oop+shape['value_offset']).value;coder=C.c_ubyte.from_address(oop+shape['coder_offset']).value
                payload=Q.from_address(value-16).value;data=C.string_at(value,payload);need(coder in(0,1),'Compact String coder')
                return list(data)if coder==0 else list(struct.unpack('<'+'H'*(payload//2),data))
            for binding,oop in zip(model['bindings'],expected):need(string(oop)==binding['utf16_units'],'Exact original ldc UTF16 contents')
            # Intern an independent but equal actual heap String, then ask its
            # generated getter again. A private per-Class intern domain fails.
            contains=fn(runtime,'boom_heap_contains',U,P,P);objnew=fn(runtime,'boom_object_new',P,P,P,P);arraynew=fn(runtime,'boom_array_new',P,P,Q,U,P)
            context=Context();units=model['bindings'][0]['utf16_units'];need(all(u<=255 for u in units),'This actual fixture value is Latin1')
            value=arraynew(heap,len(units),8,C.byref(context));copy=objnew(heap,address(f'boom_layout{cid}'),C.byref(context));need(value and copy and not context.kind,'Independent normal ASM String allocation')
            C.memmove(value,bytes(units),len(units));Q.from_address(copy+shape['value_offset']).value=value
            argv=(Q*1)(copy);intern=fn(runtime,'boom_java_string_intern',Q,P,P,P)
            need(intern(C.byref(context),argv,address('boom_java_string_intern_pool'))==expected[0]and getters[0](C.byref(context))==expected[0],'Global intern identity shared with independently allocated String')
            cases.append('Global intern identity, not merely equal private cache contents')
            roots=(Q*6)(address(model['root_symbol']),model['root_cells'],address('fixture_empty_roots'),2,address('fixture_intern_root'),1)
            freed=fn(runtime,'boom_heap_collect_spans',Q,P,P,Q)(heap,roots,3)
            need(freed not in(0,2**64-1)and all(contains(heap,oop)for oop in expected),'Registered cache/global intern roots survive actual quiescent GC')
            need(tuple(g(C.byref(context))for g in getters)==expected and not context.kind,'Same canonical strings after collection');cases.append('Explicit fixture root spans retain canonical strings across real quiescent ASM GC')
            results.append(dict(image=label,DLL=A.artifact(dll_path),passed=cases,getter_calls=768,root_cells=model['root_cells'],quiescent_GC_freed=freed))
        finally:need(destroy(heap)!=0,'Actual ASM heap destruction')
    value=dict(verified=True,projection=proof_ref,runtime=runtime_ref,scope=__doc__,results=results,commands=runs,all_processes_hidden=True,Java_executed=False,game_started=False,game_multi_core_optimization_proved=False,roots_installed_in_game_graph=False,full_game_ready=False,inputs=[A.artifact(__file__),A.artifact(A.__file__),proof_ref,proof['model'],runtime_ref,unit['object'],unit['canonical_object'],A.artifact(literal_kernel),A.artifact(kernel),A.artifact(source)])
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,proof=A.artifact(path),images=2,getter_calls=1536)),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('projection','runtime','output'):p.add_argument('--'+name,type=Path,required=True)
    main(p.parse_args())
