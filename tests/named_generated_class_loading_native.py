"""Real-heap matcher execution against both assembled definition-data objects.

Unused definition dependencies are explicit inert ASM fixture symbols. No
definition service or Java callback is linked or executed; policy zero and
unpublished state are checked rather than treated as a successful definition.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

ROOT=Path(__file__).resolve().parents[1]
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
spec=importlib.util.spec_from_file_location('named_loading_native_IO',ROOT/'scripts/class-bytes-match-source.py')
A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A)
need,artifact,checked=A.require,A.artifact,A.checked
P,U,Q=C.c_void_p,C.c_uint32,C.c_uint64


def read(ref):return json.loads(checked(ref).read_bytes())


def execute(image,runtime_path,source,book,definition,packed,blob):
    directory=os.add_dll_directory(str(runtime_path.parent));runtime=C.WinDLL(str(runtime_path));dll=C.WinDLL(str(image))
    def function(lib,name,result,*args):
        fn=getattr(lib,name);fn.restype=result;fn.argtypes=args;return fn
    create=function(runtime,'boom_heap_create',P,Q);destroy=function(runtime,'boom_heap_destroy',U,P)
    array_new=function(runtime,'boom_array_new',P,P,C.c_int32,U,P)
    store=function(runtime,'boom_array_store',U,P,C.c_int32,Q,U,P)
    match=function(dll,'boom_class_bytes_match',P,P,P,P,U)
    address=lambda name:C.addressof(C.c_byte.in_dll(dll,name))
    rows=address('boom_class_bytes_match_rows');pool=address('boom_class_bytes_match_pool')
    state=address('boom_class_definition_rows');state_bytes=definition['name_capacity']*3*4*8
    defs=address('boom_class_define_builtin_rows');control=address('boom_class_definition_control')
    need(C.string_at(rows,len(packed))==packed and C.string_at(address('boom_class_bytes_match_bytes'),len(blob))==blob,
        'Actual linked matcher rows and all Class bytes equal the source output')
    expected_defs=b''.join(struct.pack('<12I2Q',*[r[k]for k in ['class_id','name_id','defining_loader','module',
        'policy','parent','dependency_first','dependency_count','matcher_index','PD_alias_owner','runtime_package']],0,0,0)
        for r in definition['rows'])
    need(C.string_at(defs,len(expected_defs))==expected_defs and not any(C.string_at(state,state_bytes))and
         not any(C.string_at(control,32)),'Linked immutable definition records and initial state are exact')
    proxy=source['append']['class_id'];entry=next(r for r in definition['rows']if r['class_id']==proxy)
    need(entry['policy']==0 and entry['executable_admission_pending'],'Recognition must not grant executable definition admission')
    heap=create(16*1024*1024);need(heap,'Create real assembly runtime heap')
    heap_cell=Q.in_dll(dll,'boom_heap_ptr');heap_cell.value=heap
    calls=0;arrays={};cases=[]
    def context(kind=0,pending=0):
        return (Q*4)((0x12345678<<32)|kind,0x9988776655443322,pending,0x1020304050607080)
    def array(raw):
        ctx=context();before=bytes(ctx);oop=array_new(heap,len(raw),8,C.addressof(ctx))
        need(oop and bytes(ctx)==before,'Real byte-array allocation preserves complete Context')
        for index,byte in enumerate(raw):store(oop,index,byte,8,C.addressof(ctx))
        need(bytes(ctx)==before and C.string_at(oop,len(raw))==raw,'Every Class byte stored through real assembly array API')
        return oop
    def check(label,oop,length,loader,index=None,offset=0,kind=0,pending=0,error=0):
        nonlocal calls
        ctx=context(kind,pending);before=bytes(ctx);request=(Q*4)()
        struct.pack_into('<QiiIIQ',request,0,oop or 0,offset,length,loader,0,0)
        request_before=bytes(request)
        returned=match(C.addressof(ctx),C.addressof(request),pool,0)or 0;calls+=1
        need(returned==(rows+index*40 if index is not None else 0),label+': exact original row pointer')
        expected=bytearray(before)
        if error:struct.pack_into('<I',expected,0,error)
        need(bytes(ctx)==expected and bytes(request)==request_before,label+': full Context and request immutable')
        cases.append(label)
    try:
        for index,item in enumerate(book['classes']):
            raw=blob[item['offset']:item['offset']+item['length']];oop=array(raw);arrays[item['class_id']]=oop
            check('complete Class '+str(item['class_id']),oop,len(raw),item['loader'],index)
        item=next(r for r in book['classes']if r['class_id']==proxy);idx=source['append']['matcher_index']
        raw=blob[item['offset']:item['offset']+item['length']];oop=arrays[proxy]
        check('generated exact bytes repeated',oop,len(raw),0,idx)
        padded=array(b'padding'+raw+b'ending');check('generated slice',padded,len(raw),0,idx,offset=7)
        for position in [0,len(raw)//2,len(raw)-1]:
            ctx=context();store(oop,position,raw[position]^0x80,8,C.addressof(ctx))
            check('generated changed byte '+str(position),oop,len(raw),0,error=20)
            store(oop,position,raw[position],8,C.addressof(ctx))
        for loader in [1,2]:check('generated wrong loader '+str(loader),oop,len(raw),loader,error=20)
        for label,kind,pending in [('existing error',9,0),('pending low',0,1),('pending high',0,1<<63)]:
            check(label,oop,len(raw),0,kind=kind,pending=pending)
        check('negative slice',oop,len(raw),0,offset=-1,error=5)
        check('slice past array',oop,len(raw),0,offset=1,error=5)
        check('null array',0,len(raw),0,error=4)
        def worker(number):
            for repeat in range(256):
                ctx=context();before=bytes(ctx);request=(Q*4)()
                struct.pack_into('<QiiIIQ',request,0,oop,0,len(raw),0,0,0)
                result=match(C.addressof(ctx),C.addressof(request),pool,0)or 0
                need(result==rows+idx*40 and bytes(ctx)==before,'Concurrent immutable generated matcher')
            return number
        with ThreadPoolExecutor(max_workers=8)as threads:
            need(sorted(threads.map(worker,range(8)))==list(range(8)),'Eight matcher workers completed')
        need(C.string_at(rows,len(packed))==packed and C.string_at(defs,len(expected_defs))==expected_defs and
             not any(C.string_at(state,state_bytes))and not any(C.string_at(control,32))and
             Q.in_dll(dll,'fixture_definition_callback_calls').value==0,
             'Matching never changes definitions, reserves state or invokes a Java callback')
    finally:
        heap_cell.value=0;need(destroy(heap)==1,'Real heap destroyed');directory.close()
    return dict(verified=True,all_Class_rows_checked=len(book['classes']),generated_Class_ID=proxy,
        sequential_cases=len(cases),concurrent_workers=8,concurrent_calls=2048,
        matcher_calls=calls+2048,actual_linked_definition_data=True,actual_assembly_runtime_heap=True,
        all_inputs_immutable=True,definition_state_all_zero=True,definition_callback_calls=0,
        definition_policy=0,Class_defined=False,cases=cases)


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    for name in ['source','machine','matcher-machine','runtime','output']:cli.add_argument('--'+name,type=Path,required=True)
    args=cli.parse_args();out=args.output.resolve();need(out.is_relative_to(ROOT/'.boom')and not out.exists(),'Fresh ignored native output')
    refs=[artifact(path)for path in [__file__,args.source,args.machine,args.matcher_machine,args.runtime,TOOLS/'ml64.exe',TOOLS/'link.exe']]
    source,machine,matcher=(read(ref)for ref in refs[1:4]);book=read(source['outputs']['matcher_book']);definition=read(source['outputs']['definition_model'])
    need(machine['verified']and machine['Source']==refs[1]and source['verified']and not source['initial_state_seeded'],
        'Completed source and paired loading-data machine proof required')
    kernel_source=read(matcher['source_verification']);kernel=artifact(A.KERNEL)
    need(kernel in kernel_source['inputs']and checked(kernel_source['assembly']).read_bytes()==
        b'option casemap:none\n'+checked(kernel).read_bytes().replace(b'\r\n',b'\n')+b'\nEND\n',
        'Retained matcher COFF must bind the exact current whole assembly kernel')
    pair=read(matcher['paired_COFF']);need(pair['verified']and pair['whole_nondebug_COFF_equal'],'Actual/canonical matcher COFF proof')
    unit,=[u for u in machine['units']if u['role']=='definition-data']
    imports=['boom_class_loading_find_pool','boom_class_loading_pool','boom_class_protection_domain_pool','boom_heap_ptr','boom_java_class_pool','boom_m41549']
    need(unit['imports']==imports,'Exact six inert fixture dependencies; only heap cell is used by matcher')
    refs += [source['outputs']['matcher_book'],source['outputs']['definition_model'],book['rows'],book['blob'],
        matcher['source_verification'],matcher['paired_COFF'],kernel_source['assembly'],kernel,
        pair['actual_object'],pair['canonical_object'],unit['object'],unit['canonical_object']]
    packed,blob=checked(book['rows']).read_bytes(),checked(book['blob']).read_bytes()
    runtime_lib=args.runtime.with_suffix('.lib');refs.append(artifact(runtime_lib))
    out.mkdir();shutil.copyfile(args.runtime,out/'boom-runtime.dll')
    text='OPTION CASEMAP:NONE\n.data\n'
    for name in imports[:-1]+['fixture_definition_callback_calls']:text+=f'PUBLIC {name}\n{name} QWORD 0\n'
    text+='.code\nPUBLIC boom_m41549\nboom_m41549 PROC\n inc QWORD PTR [fixture_definition_callback_calls]\n mov DWORD PTR [rcx],20\n xor eax,eax\n ret\nboom_m41549 ENDP\nEND\n'
    asm=out/'inert-definition-dependencies.asm';asm.write_text(text,encoding='utf8',newline='\n')
    def run(command,label):
        with (out/(label+'.log')).open('xb')as log:
            result=subprocess.run(command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=120)
        need(result.returncode==0,label+' build failed')
    fixture=out/'fixture.obj';run([str(TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(fixture),str(asm)],'fixture-ml64')
    reports=[];exports=unit['exports']+['boom_class_bytes_match','boom_heap_ptr','fixture_definition_callback_calls']
    for label,key,matcher_key in [('actual','object','actual_object'),('canonical','canonical_object','canonical_object')]:
        dll=out/(label+'.dll')
        run([str(TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT','/BREPRO',
            '/OUT:'+str(dll),str(checked(unit[key])),str(checked(pair[matcher_key])),str(fixture),str(runtime_lib),
            *['/EXPORT:'+name for name in exports]],label+'-link')
        report=execute(dll,out/'boom-runtime.dll',source,book,definition,packed,blob);report['DLL']=artifact(dll);reports.append(report)
        print(json.dumps(dict(completed=label,Class_rows=report['all_Class_rows_checked'],concurrent_calls=2048)),flush=True)
    for ref in refs:checked(ref)
    proof=dict(verified=True,scope='Both actual/canonical linked matcher-data objects; real byte arrays; inert unused definition dependencies',
        source=refs[1],machine=refs[2],matcher_machine=refs[3],runtime=refs[4],reports=reports,inputs=refs,
        inputs_before_after_equal=True,actual_game_graph_installed=False,definition_executed=False,Class_defined=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,proof=artifact(out/'verification.json'),DLLs=2)),flush=True)


if __name__=='__main__':main()
