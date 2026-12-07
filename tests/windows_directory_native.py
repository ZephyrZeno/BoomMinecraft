"""Real ASM directory ownership/loans with real Windows and controlled peers.

Production Core/Span and directory objects are unchanged. Java Class, String,
constructor and Throwable peers are instrumented; actual Main is separate.
"""
from pathlib import Path
import argparse,importlib.util,json,ctypes as C,subprocess,struct,copy,os,threading,time
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('directory_tests_Source',ROOT/'scripts/windows-directory-source.py');G=load('directory_tests_Java_peers',ROOT/'tests/network_interface_objects_native.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def save(path,value):
    with path.open('x',encoding='utf8')as f:json.dump(value,f,indent=2);f.write('\n')
    return A.artifact(path)

def peers(p,network,controlled):
    text=G.peers(network);assert text.endswith('END\n');text=text[:-4];ids={c['name']:c['id']for c in p['classes']};layouts={r['name']:r['candidate']for r in p['layouts']};text+='''.data
ALIGN 8
PUBLIC boom_provider_owned_unsafe_pool
boom_provider_owned_unsafe_pool DWORD 04E574F55h,1
 QWORD 0
 DWORD 1,32
 QWORD 0
PUBLIC boom_windows_nio_dispatcher_pool
boom_windows_nio_dispatcher_pool DWORD 044494E57h,1,224,1
 BYTE 208 DUP(0)
'''
    for name in(F.ERROR,F.FIRST):
        cid=ids[name];l=layouts[name];text+=f'ALIGN 8\nPUBLIC boom_layout{cid}\nboom_layout{cid} DWORD 04F424A43h,2\n QWORD {l["payload_bytes"]}\n DWORD {l["reference_prefix"]},{len(l["fields"])}\nPUBLIC boom_class{cid}\nboom_class{cid} QWORD 0\n'
    text+=f'PUBLIC boom_class{ids[F.OWNER]}\nboom_class{ids[F.OWNER]} QWORD 0\n'
    for n in p['natives']:text+=f'PUBLIC boom_trace_method{n["method"]}\nboom_trace_method{n["method"]} QWORD 0\n'
    uid=p['constructors'][0]['method'];offset=next(f['offset']for f in layouts[F.ERROR]['fields']if f['member']['name']=='lastError');text+=f'''.code
PUBLIC boom_m{uid}
boom_m{uid} PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rdx
 call test_tick
 test eax,eax
 jnz dir_test_ctor_done
 mov rax,QWORD PTR [rbx]
 mov edx,DWORD PTR [rbx+8]
 mov DWORD PTR [rax+{offset}],edx
dir_test_ctor_done:
 xor eax,eax
 add rsp,32
 pop rbx
 ret
boom_m{uid} ENDP
'''
    if controlled:text+='''EXTERN SetLastError:PROC
EXTERN SetEvent:PROC
EXTERN WaitForSingleObject:PROC
EXTERN boom_windows_directory_calls:BYTE
.data
ALIGN 8
PUBLIC test_find_data
test_find_data BYTE 592 DUP(0)
PUBLIC test_errors
test_errors DWORD 0,0,0
PUBLIC test_api_calls
test_api_calls DWORD 0,0,0
PUBLIC test_raw_handle
test_raw_handle QWORD 256
PUBLIC test_next_left
test_next_left DWORD 1
PUBLIC test_fault_span
test_fault_span DWORD 0
PUBLIC test_saved_token
test_saved_token QWORD 0
PUBLIC test_entered
test_entered DWORD 0
PUBLIC test_gate
test_gate QWORD 0
.code
dir_test_copy PROC PRIVATE
 lea r10,test_find_data
 xor r11d,r11d
dir_test_copy_loop:
 mov rax,QWORD PTR [r10+r11*8]
 mov QWORD PTR [rdx+r11*8],rax
 inc r11d
 cmp r11d,74
 jb dir_test_copy_loop
 ret
dir_test_copy ENDP
PUBLIC FindFirstFileW
FindFirstFileW PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lock inc DWORD PTR [test_api_calls]
 mov ecx,DWORD PTR [test_errors]
 test ecx,ecx
 jnz dir_test_first_error
 call dir_test_copy
 cmp DWORD PTR [test_fault_span],0
 je dir_test_first_ok
 lea r10,boom_windows_directory_calls
 mov rax,QWORD PTR [r10+32]
 mov QWORD PTR [test_saved_token],rax
 xor QWORD PTR [r10+32],0400h
dir_test_first_ok:
 mov rax,QWORD PTR [test_raw_handle]
 add rsp,40
 ret
dir_test_first_error:
 call SetLastError
 mov rax,-1
 add rsp,40
 ret
FindFirstFileW ENDP
PUBLIC FindNextFileW
FindNextFileW PROC FRAME
 push rbx
 .pushreg rbx
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rdx
 lock inc DWORD PTR [test_api_calls+4]
 mov rcx,QWORD PTR [test_gate]
 test rcx,rcx
 jz dir_test_next_ready
 lock inc DWORD PTR [test_entered]
 mov edx,5000
 call WaitForSingleObject
 cmp eax,0
 je dir_test_next_ready
 mov ecx,1460
 jmp dir_test_next_error
dir_test_next_ready:
 mov ecx,DWORD PTR [test_errors+4]
 test ecx,ecx
 jnz dir_test_next_error
 cmp DWORD PTR [test_next_left],0
 je dir_test_eof
 lock dec DWORD PTR [test_next_left]
 mov rdx,rbx
 call dir_test_copy
 mov eax,1
 jmp dir_test_next_done
dir_test_eof:
 mov ecx,18
dir_test_next_error:
 call SetLastError
 xor eax,eax
dir_test_next_done:
 add rsp,32
 pop rbx
 ret
FindNextFileW ENDP
PUBLIC FindClose
FindClose PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 lock inc DWORD PTR [test_api_calls+8]
 mov ecx,DWORD PTR [test_errors+8]
 test ecx,ecx
 jnz dir_test_close_error
 mov eax,1
 add rsp,40
 ret
dir_test_close_error:
 call SetLastError
 xor eax,eax
 add rsp,40
 ret
FindClose ENDP
'''
    return text+'END\n'

def run(args):
    mr=A.artifact(args.machine);machine=read(mr);sr=machine['Source'];source=read(sr);nr=source['native_Source'];p=read(nr);unit=next(u for u in machine['units']if u['role']=='Windows-NIO-directory-native');assert A.checked(unit['assembly']).read_text(encoding='utf8')==F.assembly(p)and unit['complete_COFF_equal'];deps=source['dependencies'];abi=read(p['SDK_ABI']);assert read(abi['layout'])==p['SDK_layout'];network_ref=A.artifact(args.network_Source);network=read(network_ref);runtime=A.artifact(args.runtime);runtime_lib=A.artifact(args.runtime.with_suffix('.lib'));out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);rejected=[]
    base=(read(p['batch_summary']),p['classes'],p['layouts'],read(p['original_Source']),A.checked(p['retained_Trace']['assembly']).read_text(encoding='utf8'),A.checked(p['previous_diagnostics']['assembly']).read_text(encoding='utf8'),p['SDK_layout'],A.checked(p['reference_C']));assert F.qualify(*base)['natives']==p['natives'];er=read(source['entry_projection']);assert F.restore_entry(A.checked(er['assembly']).read_text(encoding='utf8'),er)==A.checked(er['previous']['assembly']).read_text(encoding='utf8');assert(er['new_root_spans'],er['new_selected_spans'],er['new_selected_cells'])==(91,81,54423)
    for label,key,value in(('pointer width','pointer_bytes',4),('find data stride','WIN32_FIND_DATAW.bytes',600),('name offset','WIN32_FIND_DATAW.cFileName',48),('name bound','WIN32_FIND_DATAW.cFileName_units',261),('wrong EOF','ERROR_NO_MORE_FILES',2),('noninteger enum','ERROR_INVALID_HANDLE',True)):
        bad=dict(p['SDK_layout']);bad[key]=value
        try:F.validate_abi(bad)
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    for label,index,alter in(('FirstFile layout identity',2,lambda v:next(l for l in v if l['name']==F.FIRST)['candidate']['fields'][0].update(offset=8)),('missing original exception constructor',3,lambda v:v['selected_methods'].pop(str(p['constructors'][0]['method']))),('already provided native',3,lambda v:v['selected_runtime_provider_natives'].update({str(p['natives'][0]['method']):{}})),('foreign loader',1,lambda v:next(c for c in v if c['name']==F.FIRST)['origin'].update(loader='application'))):
        bad=list(base);bad[index]=copy.deepcopy(bad[index]);alter(bad[index])
        try:F.qualify(*bad)
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    with(out/'SDK-replay.json').open('xb')as log:r=subprocess.run([str(A.checked(abi['probe_EXE']))],stdout=log,stderr=subprocess.STDOUT,timeout=20,creationflags=subprocess.CREATE_NO_WINDOW)
    assert r.returncode==0 and json.loads((out/'SDK-replay.json').read_bytes())==p['SDK_layout'];images=[];exports=['boom_windows_directory_service','boom_windows_directory_pool,DATA','boom_windows_directory_handles,DATA','boom_windows_directory_calls,DATA','boom_windows_directory_roots,DATA','boom_windows_directory_counters,DATA','boom_windows_directory_drain','boom_windows_directory_write_report','boom_native_memory_init','boom_native_memory_service','boom_native_memory_close','boom_heap_ptr,DATA','boom_provider_owned_unsafe_pool,DATA','test_calls,DATA','test_fail_at,DATA']
    first=next(c['id']for c in p['classes']if c['name']==F.FIRST);error=next(c['id']for c in p['classes']if c['name']==F.ERROR);exports+=['boom_layout'+str(first)+',DATA','boom_layout'+str(error)+',DATA']
    for name in('real','controlled'):
        folder=out/name;folder.mkdir();asm=folder/'peers.asm';asm.write_text(peers(p,network,name=='controlled'),encoding='utf8',newline='\n');obj=folder/'peers.obj'
        with(folder/'assemble.log').open('xb')as log:r=subprocess.run([str(args.assembler),'/nologo','/c','/Fo'+str(obj),str(asm)],stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(name,'assemble');dll=folder/'directory.dll';more=[n+',DATA'for n in('test_find_data','test_errors','test_api_calls','test_raw_handle','test_next_left','test_fault_span','test_saved_token','test_entered','test_gate')]if name=='controlled'else[];cmd=[str(args.linker),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),str(A.checked(unit['object'])),str(A.checked(deps['core']['object'])),str(A.checked(deps['span']['object'])),str(obj),str(A.checked(runtime_lib)),str(args.kernel32)]+['/EXPORT:'+n for n in exports+more]
        with(folder/'link.log').open('xb')as log:r=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(name,'link');images.append(dict(name=name,DLL=A.artifact(dll),fixture_assembly=A.artifact(asm),fixture_object=A.artifact(obj)))
    (out/'boom-runtime.dll').hardlink_to(A.checked(runtime));rt=C.WinDLL(str(out/'boom-runtime.dll'));U=C.c_uint32;Q=C.c_uint64;V=C.c_void_p;reports=[]
    def proc(dll,name,result,*types):f=getattr(dll,name);f.restype,f.argtypes=result,types;return f
    create_heap=proc(rt,'boom_heap_create',V,Q);destroy_heap=proc(rt,'boom_heap_destroy',U,V);new_object=proc(rt,'boom_object_new',V,V,V,V);heap_alloc=proc(rt,'boom_heap_alloc',V,V,Q,U,Q);kernel=C.WinDLL('kernel32.dll');sdk_first=proc(kernel,'FindFirstFileW',V,C.c_wchar_p,V);sdk_next=proc(kernel,'FindNextFileW',U,V,V);sdk_close=proc(kernel,'FindClose',U,V);create_event=proc(kernel,'CreateEventW',V,V,U,U,V);set_event=proc(kernel,'SetEvent',U,V);close_handle=proc(kernel,'CloseHandle',U,V);handle_count=proc(kernel,'GetProcessHandleCount',U,V,V)
    def at(ptr,off=0,fmt='<Q'):return struct.unpack(fmt,C.string_at(ptr+off,struct.calcsize(fmt)))[0]
    def ctx():return(Q*4)(777<<32,888+(5<<32),0,0x1122334455667788)
    def string(ptr):return C.string_at(ptr+8,at(ptr,0,'<I')*2).decode('utf-16le')
    sandbox=out/'sandbox';sandbox.mkdir()
    for name in('alpha.txt','星空.txt','moon_🌙.txt'):(sandbox/name).write_text(name,encoding='utf8')
    (sandbox/'child').mkdir();pattern=str(sandbox/'*');reference=[];fd=C.create_string_buffer(592);h=sdk_first(pattern,fd);assert h not in(None,C.c_void_p(-1).value)
    try:
        while True:
            raw=bytes(fd);name=raw[44:564].decode('utf-16le').split('\0',1)[0];reference.append((name,struct.unpack_from('<I',raw)[0]))
            if not sdk_next(h,fd):break
    finally:assert sdk_close(h)
    for record in images:
        image=C.WinDLL(str(A.checked(record['DLL'])));call=proc(image,'boom_windows_directory_service',Q,V,V,V,U);drain=proc(image,'boom_windows_directory_drain',U);write_report=proc(image,'boom_windows_directory_write_report',U);init=proc(image,'boom_native_memory_init',U,V,Q,U,Q);memory=proc(image,'boom_native_memory_service',U,V);close_core=proc(image,'boom_native_memory_close',U,V);pool=(Q*8).in_dll(image,'boom_windows_directory_pool');counters=(Q*8).in_dll(image,'boom_windows_directory_counters');roots=(Q*256).in_dll(image,'boom_windows_directory_roots');calls=(C.c_ubyte*49152).in_dll(image,'boom_windows_directory_calls');unsafe=(Q*4).in_dll(image,'boom_provider_owned_unsafe_pool');heap=Q.in_dll(image,'boom_heap_ptr');heap.value=create_heap(1<<20);assert heap.value;owner=(Q*16)();assert init(owner,128,64,1<<20)==0;unsafe[1]=C.addressof(owner);first_layout=C.addressof((C.c_ubyte*24).in_dll(image,'boom_layout'+str(first)));ticks=U.in_dll(image,'test_calls');fail=U.in_dll(image,'test_fail_at');cases=[];allocations=[]
        def allocate(n):
            job=(Q*16)();job[0]=C.addressof(owner);job[2]=n;assert memory(job)==0 and job[5];allocations.append(job[5]);return job[5]
        def free_all():
            for address in allocations:
                job=(Q*16)();job[0]=C.addressof(owner);job[1]=address;C.cast(job,C.POINTER(U))[18]=2;assert memory(job)==0
            allocations.clear()
        def path(text):raw=(text+'\0').encode('utf-16le');ptr=allocate(len(raw));C.memmove(ptr,raw,len(raw));return ptr
        def obj():c=ctx();value=new_object(heap.value,first_layout,c);assert value and at(C.addressof(c),0,'<I')==0;return value
        def invoke(op,a,b=0):
            c=ctx();argv=(Q*2)(a,b);value=call(c,argv,C.addressof(pool),op);assert c[3]==0x1122334455667788 and not any(roots);return value,c
        def clean(c):assert at(C.addressof(c),0,'<I')==0 and c[2]==0 and c[0]==777<<32 and c[1]==888+(5<<32)
        def pending(c,code):assert at(C.addressof(c),0,'<I')==16 and c[2]and at(c[2],52,'<I')==code
        if record['name']=='real':
            baseline=U();assert handle_count(V(-1),C.byref(baseline));ptr=path(pattern);output=allocate(592);dataobj=obj();value,c=invoke(0,ptr,dataobj);clean(c);assert value==0;h=at(dataobj,8);names=[(string(at(dataobj)),at(dataobj,16,'<I'))]
            while True:
                value,c=invoke(2,h,output);clean(c)
                if not value:break
                names.append((string(value),at(output,0,'<I')))
            value,c=invoke(3,h);clean(c);after=U();assert handle_count(V(-1),C.byref(after))and after.value==baseline.value;assert sorted(names)==sorted(reference);cases.append(dict(case='real_FirstFile_original_fields_next_UTF16_EOF_and_FindClose',entries=len(names),OS_handle_count_balanced=True,passed=True));h,c=invoke(1,ptr,output);clean(c);names=[(C.string_at(output+44,520).decode('utf-16le').split('\0',1)[0],at(output,0,'<I'))]
            while True:
                value,c=invoke(2,h,output);clean(c)
                if not value:break
                names.append((string(value),at(output,0,'<I')))
            _,c=invoke(3,h);clean(c);assert sorted(names)==sorted(reference);cases.append(dict(case='real_FirstFile1_native_output_record_and_next',entries=len(names),passed=True));_,c=invoke(0,path(str(sandbox/'missing'/'*')),obj());assert at(C.addressof(c),0,'<I')==16 and c[2];cases.append(dict(case='real_missing_path_uses_original_WindowsException_contract_with_controlled_Java_peer',passed=True))
        else:
            row=(C.c_ubyte*592).in_dll(image,'test_find_data');errors=(U*3).in_dll(image,'test_errors');api_calls=(U*3).in_dll(image,'test_api_calls');raw_handle=Q.in_dll(image,'test_raw_handle');next_left=U.in_dll(image,'test_next_left');fault=U.in_dll(image,'test_fault_span');saved_token=Q.in_dll(image,'test_saved_token');entered=U.in_dll(image,'test_entered');gate=Q.in_dll(image,'test_gate');struct.pack_into('<I',row,0,0x20);name=('native_🌙\0').encode('utf-16le');C.memmove(C.addressof(row)+44,name,len(name));ptr=path(pattern);output=allocate(592)
            for raw in(0,0x100):
                raw_handle.value=raw;dataobj=obj();_,c=invoke(0,ptr,dataobj);clean(c);assert at(dataobj,8)==raw and string(at(dataobj))=='native_🌙';next_left.value=1;value,c=invoke(2,raw,output);clean(c);assert string(value)=='native_🌙';value,c=invoke(2,raw,output);clean(c);assert value==0;_,c=invoke(3,raw);clean(c);cases.append(dict(case='controlled_raw_handle_not_encoded_including_zero_handle_UTF16_and_EOF',raw_handle=raw,passed=True))
            _,c=invoke(3,0x777);pending(c,6);cases.append(dict(case='unknown_handle_refused_without_closing_unowned_resource',passed=True))
            for error in(2,5,87):errors[0]=error;_,c=invoke(0,ptr,obj());pending(c,error);cases.append(dict(case='FindFirstFile_failure',status=error,passed=True))
            errors[0]=0;raw_handle.value=0x200;h,c=invoke(1,ptr,output);clean(c);errors[1]=5;_,c=invoke(2,h,output);pending(c,5);errors[1]=0;errors[2]=5;_,c=invoke(3,h);pending(c,5);assert counters[5]==1;errors[2]=0;_,c=invoke(3,h);clean(c);assert counters[5]==0;cases.append(dict(case='next_error_and_failed_close_retain_ownership_for_retry',passed=True));fail.value=1;ticks.value=0;before=counters[3];_,c=invoke(0,ptr,obj());assert at(C.addressof(c),0,'<I')==3 and counters[5]==0 and counters[3]==before+1;fail.value=0;cases.append(dict(case='String_creation_failure_closes_unpublished_handle',passed=True))
            for step in(1,2):fail.value=step;ticks.value=0;errors[0]=5;_,c=invoke(0,ptr,obj());assert at(C.addressof(c),0,'<I')==3 and c[2]==0;cases.append(dict(case='WindowsException_peer_failure_preserves_opaque_Context_and_no_roots',step=step,passed=True))
            errors[0]=fail.value=0;small=allocate(591);before=api_calls[0];_,c=invoke(1,ptr,small);assert at(C.addressof(c),0,'<I')==7 and api_calls[0]==before;cases.append(dict(case='short_native_output_rejected_before_OS',passed=True));same=allocate(1024);raw=(pattern+'\0').encode('utf-16le');C.memmove(same,raw,len(raw));_,c=invoke(1,same,same+256);assert at(C.addressof(c),0,'<I')==7;cases.append(dict(case='same_allocation_path_output_alias_rejected_without_deadlock',passed=True));unterminated=allocate(4);C.memmove(unterminated,b'A\0B\0',4);before=api_calls[0];_,c=invoke(0,unterminated,obj());assert at(C.addressof(c),0,'<I')==7 and api_calls[0]==before;cases.append(dict(case='unterminated_owned_path_rejected_at_logical_bound',passed=True))
            # Independent handles must both reach the OS gate; no directory-wide
            # lock may be held across synchronous enumeration.
            active=[]
            for raw in(0x300,0x400):raw_handle.value=raw;buffer=allocate(592);h,c=invoke(1,ptr,buffer);clean(c);active.append((h,buffer))
            event=create_event(None,1,0,None);assert event;gate.value=event;entered.value=0;next_left.value=2;results=[]
            def worker(pair):results.append(invoke(2,*pair))
            threads=[threading.Thread(target=worker,args=(pair,))for pair in active]
            for thread in threads:thread.start()
            deadline=time.monotonic()+3
            while entered.value<2 and time.monotonic()<deadline:time.sleep(.01)
            overlapped=entered.value==2;assert set_event(event)
            for thread in threads:thread.join(8);assert not thread.is_alive()
            gate.value=0;assert close_handle(event)and overlapped and len(results)==2
            for value,c in results:clean(c);assert string(value)=='native_🌙'
            for h,buffer in active:_,c=invoke(3,h);clean(c)
            cases.append(dict(case='two_distinct_handles_enter_OS_concurrently',OS_threads=2,passed=True))
            # A corrupted call-local lease token must survive in persistent storage.
            fault.value=1;_,c=invoke(0,ptr,obj());assert at(C.addressof(c),0,'<I')==20 and counters[6]==1 and owner[5]==1 and counters[5]==0;fault.value=0;struct.pack_into('<Q',calls,32,saved_token.value);cases.append(dict(case='failed_span_release_retained_for_quiescent_retry',passed=True));raw_handle.value=0x600;h,c=invoke(1,ptr,output);clean(c);errors[2]=5;_,c=invoke(3,h);pending(c,5);assert drain()==5 and owner[5]==0 and counters[6]==0 and counters[5]==1;cases.append(dict(case='failed_close_survives_drain_while_persistent_span_is_released',passed=True));errors[2]=0;assert drain()==0 and counters[5]==0;cases.append(dict(case='quiescent_FindClose_retry_completes_ownership',passed=True))
        assert drain()==0 and counters[0]==counters[1]and counters[2]==counters[3]and counters[5]==counters[6]==0 and not any(roots)and owner[5]==0
        cwd=Path.cwd()
        try:os.chdir(out/record['name']);assert write_report()==0
        finally:os.chdir(cwd)
        report=out/record['name']/'boom-windows-directory.bin';raw=report.read_bytes();assert len(raw)==128 and struct.unpack_from('<4I',raw)==(0x52494457,1,128,2)and raw[56:104]==bytes(48);free_all();assert close_core(owner)==0;destroy_heap(heap.value);heap.value=0;reports.append(dict(name=record['name'],DLL=record['DLL'],cases=cases,quiescent_report=A.artifact(report),all_handles_closed=True,all_buffer_leases_released=True))
    inputs=[mr,sr,nr,source['entry_projection'],network_ref,p['SDK_ABI'],abi['layout'],abi['probe_EXE'],unit['assembly'],unit['object'],runtime,runtime_lib,A.artifact(__file__),A.artifact(F.__file__),A.artifact(G.__file__),*[A.artifact(path)for path in F.KERNELS],*[A.artifact(path)for path in(args.assembler,args.linker,args.kernel32)]]
    for key in('core','span'):inputs.extend([deps[key]['assembly'],deps[key]['object']])
    for record in images:inputs.extend([record['DLL'],record['fixture_assembly'],record['fixture_object']])
    for r in inputs:A.checked(r)
    ref=save(out/'verification.json',dict(verified=True,Source=sr,paired_machine=mr,production_directory_object=unit['object'],Source_refusals=rejected,real_and_controlled=reports,all_handles_closed=True,all_native_buffer_leases_released=True,Context24_opaque_preserved=True,registered_roots_in_actual_Entry_Source_checked=True,original_Java_peers_executed=False,original_Main_executed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False));print(json.dumps(dict(verified=True,verification=ref,Source_refusals=len(rejected),cases=sum(len(r['cases'])for r in reports))),flush=True)

if __name__=='__main__':
    a=argparse.ArgumentParser()
    for name in('machine','network-Source','runtime','assembler','linker','kernel32','output'):a.add_argument('--'+name,type=Path,required=True)
    run(a.parse_args())
