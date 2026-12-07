"""Exercise the exact entropy object with real CNG and controlled OS failures.

Class initialization and Trace peers are controlled ASM. Heap operations use
the retained real assembly runtime. Neither binary is a complete game test.
"""
from pathlib import Path
import argparse,importlib.util,json,mmap,struct,subprocess,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('seed_native_tests_Source',ROOT/'scripts/windows-seed-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def save(path,value):
    with path.open('x',encoding='utf8')as f:json.dump(value,f,indent=2);f.write('\n')
    return A.artifact(path)
def run(args):
    mr=A.artifact(args.machine);machine=read(mr);assert machine['verified'];unit=next(u for u in machine['units']if u['role']=='Windows-system-entropy-native');sr=machine['Source'];source=read(sr);qr=source['native_Source'];q=read(qr);host=q['original_Class'];uid=q['native']['method'];cid=host['id'];summary_ref=A.artifact(args.batch_summary);summary=read(summary_ref);selection=read(source['previous_source']);trace=A.checked(q['retained_native_Trace']['assembly']).read_text(encoding='utf8');old=A.checked(q['previous_native_diagnostic']['assembly']).read_text(encoding='utf8')
    parameters=dict(summary=summary,host=host,uid=uid,selection=selection,trace_source=trace,diagnostics=old,reference_c=A.checked(q['reference_C']),reference_java=A.checked(q['reference_Java']))
    again=F.qualify(**parameters);assert all(q[k]==v for k,v in again.items())and A.checked(unit['assembly']).read_text(encoding='utf8')==F.assembly(again)and unit['complete_COFF_equal']
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    rejected=[]
    def refuse(label,**changes):
        try:F.qualify(**dict(parameters,**changes))
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    refuse('different original UID',uid=uid+1)
    bad=copy.deepcopy(host);bad['name']='foreign/NativeSeedGenerator';refuse('foreign owner',host=bad)
    bad=copy.deepcopy(host);bad['origin']['loader']='application';refuse('foreign loader',host=bad)
    bad=dict(selection,selected_classes=[r for r in selection['selected_classes']if r['class_id']!=cid]);refuse('unselected declaring Class',selection=bad)
    bad=dict(selection,selected_runtime_provider_natives=dict(selection['selected_runtime_provider_natives'],**{str(uid):q['native']}));refuse('already provided native',selection=bad)
    refuse('wrong native frame flags',trace_source=trace.replace(q['trace_row'],q['trace_row'].replace(f'{uid},32\n',f'{uid},0\n'),1))
    refuse('noncanonical diagnostic',diagnostics=old.replace('PUBLIC boom_m'+str(uid)+'\n','PUBLIC foreign_native_entry\n',1))
    wrong=out/'altered-reference.c';wrong.write_bytes(A.checked(q['reference_C']).read_bytes()+b'\n');refuse('unqualified upstream reference',reference_c=wrong)
    runtime=A.artifact(args.runtime);runtime_lib=A.artifact(args.runtime_import);assembler=A.artifact(args.assembler);linker=A.artifact(args.linker);kernel32=A.artifact(args.kernel32);bcrypt=A.artifact(args.bcrypt)
    (out/'boom-runtime.dll').hardlink_to(A.checked(runtime));cases=[]
    def case(name,setup='',length=None,kind=0,result=1,route='entry',pending=0,depth=0,changed=False,enters=1):
        c=dict(id=len(cases),name=name,setup=setup,length=length,kind=kind,result=result,route=route,pending=pending,depth=depth,changed=changed,enters=enters);cases.append(c);return c
    for length in(0,1,2,31,32,255,4096):case('real length '+str(length),length=length,changed=length>=32)
    case('null array',setup=' xor esi,esi\n',kind=4,result=0)
    case('low foreign address',setup=' mov esi,1\n',kind=7,result=0)
    case('wrong primitive kind',length=32,setup=' mov QWORD PTR [rsi-8],260\n',kind=7,result=0)
    case('reference prefix',length=32,setup=' mov DWORD PTR [rsi-20],1\n',kind=7,result=0)
    case('interior forged header',length=128,setup=' mov QWORD PTR [rsi+16],64\n mov DWORD PTR [rsi+24],0B00B0001h\n mov DWORD PTR [rsi+28],0\n mov QWORD PTR [rsi+32],16\n mov QWORD PTR [rsi+40],264\n add rsi,48\n',kind=7,result=0)
    case('pending exception',length=32,setup=' mov QWORD PTR [test_context+16],01234h\n',result=0,pending=0x1234)
    case('existing error',length=32,setup=' mov DWORD PTR [test_context],7\n',kind=7,result=0,enters=0)
    case('depth limit',length=32,setup=' mov DWORD PTR [test_context+12],128\n',kind=10,result=0,depth=128,enters=0)
    case('null argv',length=32,kind=7,result=0,route='null_argv')
    case('null Context',length=32,result=0,route='null_context',enters=0)
    case('invalid operation',length=32,kind=7,result=0,route='bad_operation',enters=0)
    case('invalid pool',length=32,kind=7,result=0,route='bad_pool',enters=0)
    case('collected array',length=32,setup=' mov rcx,QWORD PTR [boom_heap_ptr]\n xor edx,edx\n xor r8d,r8d\n call boom_heap_collect\n',kind=7,result=0)
    def emit_case(c):
        code=f' lea r14,test_report+16+{c["id"]*64}\n mov DWORD PTR [r14],{c["id"]}\n call test_reset\n xor esi,esi\n'
        if c['length']is not None:
            code+=f' mov rcx,QWORD PTR [boom_heap_ptr]\n mov edx,{c["length"]}\n xor r8d,r8d\n mov r9d,264\n call boom_heap_alloc\n test rax,rax\n jz test_fatal\n mov rsi,rax\n mov rdi,rax\n mov ecx,{c["length"]}\n mov al,05Ah\n rep stosb\n'
        code+=c['setup']
        if c['length']is not None:code+=' mov QWORD PTR [inspect_ptr],rsi\n call test_snapshot\n'
        code+=' mov QWORD PTR [test_argv],rsi\n lea rcx,test_context\n lea rdx,test_argv\n'
        if c['route']=='entry':code+=f' call boom_m{uid}\n'
        elif c['route']=='null_argv':code+=f' xor edx,edx\n call boom_m{uid}\n'
        elif c['route']=='null_context':code+=f' xor ecx,ecx\n call boom_m{uid}\n'
        else:
            code+=' lea r8,boom_windows_seed_pool\n xor r9d,r9d\n'
            if c['route']=='bad_operation':code+=' mov r9d,1\n'
            else:code+=' xor r8d,r8d\n'
            code+=' call boom_windows_seed_generate\n'
        return code+' call test_store\n'
    def harness(cohort):
        defs=f'''option casemap:none
EXTERN boom_m{uid}:PROC
EXTERN boom_windows_seed_generate:PROC
EXTERN boom_windows_seed_pool:BYTE
EXTERN boom_heap_create:PROC
EXTERN boom_heap_alloc:PROC
EXTERN boom_heap_collect:PROC
EXTERN boom_heap_destroy:PROC
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
PUBLIC boom_heap_ptr
PUBLIC boom_class{cid}
PUBLIC boom_class_ensure32
PUBLIC boom_trace_pool
PUBLIC boom_trace_method{uid}
PUBLIC boom_trace_enter
PUBLIC boom_trace_leave
.data
ALIGN 8
boom_heap_ptr QWORD 0
boom_class{cid} BYTE 64 DUP(0)
boom_trace_pool BYTE 48 DUP(0)
boom_trace_method{uid} DWORD {uid},32
 QWORD 0
 DWORD 0,{cid}
 QWORD 0
test_context DWORD 0,123,456,0
 QWORD 0,011223344h
test_argv QWORD 0
inspect_ptr QWORD 0
snapshot QWORD 6 DUP(0)
test_enters DWORD 0
test_leaves DWORD 0
test_trace_bad DWORD 0
test_os_calls DWORD 0
test_os_locked DWORD 0
test_os_status DWORD 0
test_written DWORD 0
test_report DWORD 057534754h,1,{len(cohort)},64
 BYTE {64*len(cohort)} DUP(0)
test_filename WORD 114,101,112,111,114,116,46,98,105,110,0
.code
boom_class_ensure32 PROC
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_trace_enter PROC
 inc DWORD PTR [test_enters]
 cmp DWORD PTR [r8],{uid}
 jne test_bad_trace
 cmp DWORD PTR [r8+4],32
 jne test_bad_trace
 xor eax,eax
 ret
test_bad_trace:
 mov DWORD PTR [test_trace_bad],1
 mov eax,7
 ret
boom_trace_enter ENDP
boom_trace_leave PROC
 inc DWORD PTR [test_leaves]
 xor eax,eax
 ret
boom_trace_leave ENDP
test_reset PROC
 mov rax,(123 SHL 32)
 mov QWORD PTR [test_context],rax
 mov QWORD PTR [test_context+8],456
 mov QWORD PTR [test_context+16],0
 mov QWORD PTR [test_context+24],011223344h
 mov QWORD PTR [inspect_ptr],0
 mov DWORD PTR [test_enters],0
 mov DWORD PTR [test_leaves],0
 mov DWORD PTR [test_os_calls],0
 mov DWORD PTR [test_os_locked],0
 ret
test_reset ENDP
test_snapshot PROC
 mov r10,QWORD PTR [inspect_ptr]
 mov rax,QWORD PTR [r10-32]
 mov QWORD PTR [snapshot],rax
 mov rax,QWORD PTR [r10-24]
 mov QWORD PTR [snapshot+8],rax
 mov rax,QWORD PTR [r10-16]
 mov QWORD PTR [snapshot+16],rax
 mov rax,QWORD PTR [r10-8]
 mov QWORD PTR [snapshot+24],rax
 ; Inspect at most two guard QWORDs after a real small payload.
 mov r11,QWORD PTR [r10-16]
 cmp r11,4096
 ja test_snapshot_done
 mov rax,QWORD PTR [r10+r11]
 mov QWORD PTR [snapshot+32],rax
 mov rax,QWORD PTR [r10+r11+8]
 mov QWORD PTR [snapshot+40],rax
test_snapshot_done:
 ret
test_snapshot ENDP
test_store PROC
 mov DWORD PTR [r14+4],eax
 mov eax,DWORD PTR [test_context]
 mov DWORD PTR [r14+8],eax
 mov r10,QWORD PTR [boom_heap_ptr]
 mov eax,DWORD PTR [r10+8]
 mov DWORD PTR [r14+12],eax
 mov eax,DWORD PTR [test_context+4]
 mov DWORD PTR [r14+16],eax
 mov eax,DWORD PTR [test_context+8]
 mov DWORD PTR [r14+20],eax
 mov eax,DWORD PTR [test_context+12]
 mov DWORD PTR [r14+24],eax
 mov DWORD PTR [r14+28],1
 mov DWORD PTR [r14+32],1
 mov r10,QWORD PTR [inspect_ptr]
 test r10,r10
 jz test_store_counters
 xor ecx,ecx
 lea r11,snapshot
test_check_header:
 mov rax,QWORD PTR [r10+rcx-32]
 cmp rax,QWORD PTR [r11+rcx]
 jne test_header_bad
 add ecx,8
 cmp ecx,32
 jb test_check_header
 jmp test_check_guard
test_header_bad:
 mov DWORD PTR [r14+32],0
test_check_guard:
 mov r11,QWORD PTR [snapshot+16]
 cmp r11,4096
 ja test_store_counters
 mov rax,QWORD PTR [r10+r11]
 cmp rax,QWORD PTR [snapshot+32]
 jne test_guard_bad
 mov rax,QWORD PTR [r10+r11+8]
 cmp rax,QWORD PTR [snapshot+40]
 je test_changed
test_guard_bad:
 mov DWORD PTR [r14+28],0
test_changed:
 cmp r11,32
 jb test_store_counters
 mov rax,05A5A5A5A5A5A5A5Ah
 cmp QWORD PTR [r10],rax
 je test_store_counters
 mov DWORD PTR [r14+36],1
test_store_counters:
 mov eax,DWORD PTR [test_enters]
 mov DWORD PTR [r14+40],eax
 mov eax,DWORD PTR [test_leaves]
 mov DWORD PTR [r14+44],eax
 mov eax,DWORD PTR [test_os_calls]
 mov DWORD PTR [r14+48],eax
 mov eax,DWORD PTR [test_os_locked]
 mov DWORD PTR [r14+52],eax
 mov rax,QWORD PTR [test_context+16]
 mov QWORD PTR [r14+56],rax
 ret
test_store ENDP
test_seed_entry PROC FRAME
 sub rsp,72
 .allocstack 72
 .endprolog
 mov ecx,1048576
 call boom_heap_create
 test rax,rax
 jz test_fatal
 mov QWORD PTR [boom_heap_ptr],rax
'''
        defs+=''.join(emit_case(c)for c in cohort)
        defs+=''' cmp DWORD PTR [test_trace_bad],0
 jne test_fatal
 lea rcx,test_filename
 mov edx,040000000h
 xor r8d,r8d
 xor r9d,r9d
 mov QWORD PTR [rsp+32],2
 mov QWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je test_fatal
 mov r15,rax
 mov rcx,rax
 lea rdx,test_report
 mov r8d,'''+str(16+64*len(cohort))+'''
 lea r9,test_written
 mov QWORD PTR [rsp+32],0
 call WriteFile
 test eax,eax
 jz test_fatal
 mov rcx,r15
 call CloseHandle
 mov rcx,QWORD PTR [boom_heap_ptr]
 call boom_heap_destroy
 xor ecx,ecx
 call ExitProcess
test_fatal:
 mov ecx,93
 call ExitProcess
test_seed_entry ENDP
'''
        return defs
    fake='''PUBLIC BCryptGenRandom
BCryptGenRandom PROC FRAME
 push rdi
 .pushreg rdi
 .endprolog
 inc DWORD PTR [test_os_calls]
 test rcx,rcx
 jnz test_OS_bad
 cmp r9d,2
 jne test_OS_bad
 mov r10,QWORD PTR [boom_heap_ptr]
 cmp DWORD PTR [r10+8],1
 jne test_OS_bad
 mov DWORD PTR [test_os_locked],1
 mov eax,DWORD PTR [test_os_status]
 test eax,eax
 js test_OS_return
 mov rdi,rdx
 mov ecx,r8d
 mov al,042h
 rep stosb
 mov eax,DWORD PTR [test_os_status]
test_OS_return:
 pop rdi
 ret
test_OS_bad:
 mov eax,0C000000Dh
 pop rdi
 ret
BCryptGenRandom ENDP
'''
    def execute(label,cohort,stub):
        folder=out/label;folder.mkdir();asm=folder/'peer.asm';obj=folder/'peer.obj';exe=folder/'seed.exe';text=harness(cohort)+(fake if stub else '')+'END\n';asm.write_text(text,encoding='utf8',newline='\n')
        commands=[['ml64','/nologo','/c','/Fo'+str(obj),str(asm)],['link','/NOLOGO','/MACHINE:X64','/NODEFAULTLIB','/SUBSYSTEM:CONSOLE','/ENTRY:test_seed_entry','/OUT:'+str(exe),str(obj),str(A.checked(unit['object'])),str(A.checked(runtime_lib)),str(A.checked(kernel32))]+([]if stub else[str(A.checked(bcrypt))])]
        for index,cmd in enumerate(commands):
            cmd[0]=str(A.checked(assembler if index==0 else linker))
            with(folder/('build-'+str(index)+'.log')).open('xb')as log:r=subprocess.run(cmd,cwd=folder,stdout=log,stderr=subprocess.STDOUT,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
            assert r.returncode==0,(label,index)
        (folder/'boom-runtime.dll').hardlink_to(A.checked(runtime))
        with(folder/'run.log').open('xb')as log:r=subprocess.run([str(exe)],cwd=folder,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(label,r.returncode)
        raw=(folder/'report.bin').read_bytes();assert struct.unpack_from('<4I',raw)==(0x57534754,1,len(cohort),64)and len(raw)==16+64*len(cohort)
        rows=[]
        for c in cohort:
            row=struct.unpack_from('<14IQ',raw,16+64*c['id']);assert row[:9]==(c['id'],c['result'],c['kind'],0,123,456,c['depth'],1,1),(label,c['name'],row)
            assert row[10:12]==(c['enters'],c['enters'])and row[14]==c['pending'],(label,c['name'],row)
            if c['changed']:assert row[9]==1,(label,c['name'],'payload unchanged')
            if stub:assert row[12:14]==(1,1),(label,c['name'],row)
            rows.append(dict(name=c['name'],observed=list(row)))
        return dict(label=label,controlled_OS_peer=stub,real_CNG=not stub,rows=rows,assembly=A.artifact(asm),peer_object=A.artifact(obj),EXE=A.artifact(exe),report=A.artifact(folder/'report.bin'),natural_exit=0,all_production_provider_object_bytes_unchanged=True)
    real=execute('real-CNG',cases,False)
    controlled=[]
    for name,status,result in(('success',0,1),('informational NTSTATUS',0x40000000,1),('OS failure',0xc000000d,0)):
        c=dict(id=0,name=name,setup=f' mov DWORD PTR [test_os_status],0{status:08X}h\n',length=32,kind=0,result=result,route='entry',pending=0,depth=0,changed=bool(result),enters=1)
        controlled.append(execute('controlled-'+str(status),[c],True))
    inputs=[mr,sr,qr,summary_ref,source['previous_source'],unit['assembly'],unit['object'],unit['canonical_assembly'],unit['canonical_object'],runtime,runtime_lib,assembler,linker,kernel32,bcrypt,A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),q['retained_native_Trace']['assembly'],q['previous_native_diagnostic']['assembly'],q['reference_C'],q['reference_Java']]
    for r in inputs:A.checked(r)
    receipt=save(out/'verification.json',dict(verified=True,Source=sr,paired_machine=mr,source_refusals=rejected,real_OS_cases=real,controlled_OS_cases=controlled,real_frozen_assembly_heap=True,Class_and_Trace_peers_controlled=True,production_native_object_identical_across_tests=True,game_started=False,full_game_ready=False,inputs=inputs,inputs_before_after_equal=True))
    print(json.dumps(dict(verified=True,receipt=receipt,real_CNG_cases=len(cases),controlled_OS_cases=3,Source_refusals=len(rejected))),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('machine','batch-summary','runtime','runtime-import','assembler','linker','kernel32','bcrypt','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
