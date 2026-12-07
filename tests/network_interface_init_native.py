"""Test the exact network-init object with real Inet cache ASM and controlled peers.

Class/Trace peers provide deterministic failures; these cases do not run Java
initializers, enumerate interfaces, create sockets, or establish game startup.
"""
from pathlib import Path
import argparse,importlib.util,json,copy,subprocess,struct
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('network_native_tests_Source',ROOT/'scripts/network-interface-init-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def save(path,value):
    with path.open('x',encoding='utf8')as f:json.dump(value,f,indent=2);f.write('\n')
    return A.artifact(path)
def run(args):
    mr=A.artifact(args.machine);machine=read(mr);unit=next(u for u in machine['units']if u['role']=='Windows-network-initialization-native');sr=machine['Source'];source=read(sr);qr=source['native_Source'];q=read(qr);summary_ref=A.artifact(args.batch_summary);summary=read(summary_ref);selection=read(source['previous_source']);trace=A.checked(q['retained_Trace']['assembly']).read_text(encoding='utf8');old=A.checked(q['previous_diagnostics']['assembly']).read_text(encoding='utf8')
    parameters=dict(summary=summary,classes=q['original_classes'],layouts=q['original_layouts'],selection=selection,trace=trace,diagnostics=old,references=args.references)
    replay=F.qualify(**parameters);assert all(q[k]==v for k,v in replay.items())and A.checked(unit['assembly']).read_text(encoding='utf8')==F.assembly(replay)and unit['complete_COFF_equal']
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);rejected=[]
    def refuse(label,**changes):
        try:F.qualify(**dict(parameters,**changes))
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    bad=copy.deepcopy(q['original_classes']);bad[0]['origin']['loader']='application';refuse('foreign defining loader',classes=bad)
    bad=copy.deepcopy(q['original_classes']);bad[0]['origin']['sha256']='0'*64;refuse('changed original bytes digest',classes=bad)
    bad=copy.deepcopy(q['original_layouts']);bad[0]['candidate']['payload_bytes']+=8;refuse('forged compact payload',layouts=bad)
    bad=copy.deepcopy(q['original_layouts']);bad[-1]['candidate']['fields'][0]['offset']+=8;refuse('forged declared field offset',layouts=bad)
    bad=dict(selection,selected_classes=[r for r in selection['selected_classes']if r['class_id']!=5338]);refuse('missing InterfaceAddress Class state',selection=bad)
    bad=dict(selection,selected_runtime_provider_natives=dict(selection['selected_runtime_provider_natives'],**{'52093':q['natives'][0]}));refuse('already provided original native',selection=bad)
    refuse('wrong original native frame',trace=trace.replace('boom_trace_method52093 DWORD 52093,32\n','boom_trace_method52093 DWORD 52093,0\n',1))
    refuse('noncanonical native diagnostic',diagnostics=old.replace('PUBLIC boom_m52093\n','PUBLIC foreign_native\n',1))
    runtime=A.artifact(args.runtime);runtime_lib=A.artifact(args.runtime_import);assembler=A.artifact(args.assembler);linker=A.artifact(args.linker);kernel32=A.artifact(args.kernel32)
    cases=[]
    def case(name,setup='',route='clone',kind=0,ready=0,caches=(0,0,0),pending=0,calls=None):cases.append(dict(id=len(cases),name=name,setup=setup,route=route,kind=kind,ready=ready,caches=caches,pending=pending,calls=calls))
    case('original NetworkInterface native entry',route='entry',ready=2,caches=(2,2,2),calls=8)
    case('idempotent initialized cache',setup=' mov DWORD PTR [boom_network_init_ready],2\n',ready=2,caches=(2,2,2),calls=7)
    for index,family in enumerate((0,4,6)):case('original Inet init '+str(family),route='inet'+str(index),caches=tuple(2 if i==index else 0 for i in range(3)),calls=3)
    for name,setup in(('wrong magic',' mov DWORD PTR [clone_pool],0\n'),('wrong ABI',' mov DWORD PTR [clone_pool+4],2\n'),('wrong pool width',' mov DWORD PTR [clone_pool+8],72\n'),('wrong field count',' mov DWORD PTR [clone_pool+12],8\n'),('nonzero reserved',' mov QWORD PTR [clone_pool+56],1\n'),('invalid ready state',' mov DWORD PTR [boom_network_init_ready],1\n'),('wrong class identity',' inc DWORD PTR [clone_classes]\n'),('field outside payload',' mov QWORD PTR [clone_fields+8],4096\n'),('reference with scalar width',' mov DWORD PTR [clone_fields+4],4\n'),('wrong scalar alignment',' mov QWORD PTR [clone_fields+64+8],49\n'),('wrong scalar prefix',' mov QWORD PTR [clone_fields+64+8],0\n'),('invalid field owner',' mov DWORD PTR [clone_fields],2\n'),('invalid reference flag',' mov DWORD PTR [clone_fields+20],2\n'),('wrong ctor owner',' mov DWORD PTR [clone_ctors],1\n'),('invalid ctor slot',' mov DWORD PTR [clone_ctors+4],65535\n'),('invalid ctor access',' mov DWORD PTR [clone_ctors+12],8\n'),('invalid stage family',' mov DWORD PTR [clone_stages+24],5\n')):
        case(name,setup=setup,kind=7,ready=1 if name=='invalid ready state'else 0,calls=1 if name=='invalid stage family'else 0)
    case('existing Context kind',setup=' mov DWORD PTR [test_context],20\n',kind=20,calls=0)
    case('existing pending exception',setup=' mov QWORD PTR [test_context+16],01234h\n',pending=0x1234,calls=0)
    case('null Context',route='null',calls=0)
    case('InterfaceAddress initialization fails',setup=' mov DWORD PTR [fail_at],1\n',kind=20,calls=1)
    case('InetAddress initialization fails',setup=' mov DWORD PTR [fail_at],2\n',kind=20,calls=2)
    case('IPv4 initialization fails after base cache',setup=' mov DWORD PTR [fail_at],4\n',kind=20,caches=(2,0,0),calls=4)
    case('pending during dependency',setup=' mov DWORD PTR [pending_at],2\n',pending=0x5678,calls=2)
    header='option casemap:none\n'
    imports={'boom_network_interface_init':'PROC','boom_network_init_pool':'BYTE','boom_network_init_stages':'BYTE','boom_network_init_ready':'DWORD',**{'ni_inet'+str(f)+'_cache':'BYTE'for f in(0,4,6)},**{'boom_m'+str(n['method']):'PROC'for n in q['natives']},'CreateFileW':'PROC','WriteFile':'PROC','CloseHandle':'PROC','ExitProcess':'PROC'}
    header+=''.join('EXTERN '+n+':'+k+'\n'for n,k in imports.items())
    header+='PUBLIC boom_class_ensure32\nPUBLIC boom_trace_enter\nPUBLIC boom_trace_leave\nPUBLIC boom_trace_pool\n.data\nALIGN 8\nboom_trace_pool BYTE 48 DUP(0)\n'
    for host in q['original_classes']:
        cid=host['id'];header+=f'PUBLIC boom_class{cid}\nPUBLIC boom_t{cid}\nboom_class{cid} DWORD 0434C4153h,2,2,0\n QWORD 0\n DWORD {cid},0\n QWORD 0,0,0,0\nboom_t{cid} DWORD 054595045h,1,1,0\n QWORD 0,0\n DWORD 0,0\n'
    for n in q['natives']:
        uid,cid=n['method'],n['class_id'];header+=f'PUBLIC boom_trace_method{uid}\nboom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n DWORD 0,{cid}\n QWORD 0\n'
    header+=f'''test_context DWORD 0,123,456,0
 QWORD 0,011223344h
class_calls DWORD 0
fail_at DWORD 0
pending_at DWORD 0
trace_enters DWORD 0
trace_leaves DWORD 0
test_written DWORD 0
ALIGN 8
clone_pool BYTE 64 DUP(0)
clone_classes BYTE 64 DUP(0)
clone_fields BYTE 288 DUP(0)
clone_ctors BYTE 48 DUP(0)
clone_stages BYTE 96 DUP(0)
test_filename WORD 114,101,112,111,114,116,46,98,105,110,0
test_report DWORD 04E495454h,1,{len(cases)},64
 BYTE {64*len(cases)} DUP(0)
.code
boom_class_ensure32 PROC
 inc DWORD PTR [class_calls]
 mov eax,DWORD PTR [class_calls]
 cmp eax,DWORD PTR [fail_at]
 je peer_failure
 cmp eax,DWORD PTR [pending_at]
 je peer_pending
 xor eax,eax
 ret
peer_failure:
 mov DWORD PTR [rdx],20
 mov eax,1
 ret
peer_pending:
 mov QWORD PTR [rdx+16],05678h
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_trace_enter PROC
 inc DWORD PTR [trace_enters]
 xor eax,eax
 ret
boom_trace_enter ENDP
boom_trace_leave PROC
 inc DWORD PTR [trace_leaves]
 xor eax,eax
 ret
boom_trace_leave ENDP
test_reset PROC
 mov DWORD PTR [test_context],0
 mov DWORD PTR [test_context+12],0
 mov QWORD PTR [test_context+16],0
 mov DWORD PTR [class_calls],0
 mov DWORD PTR [fail_at],0
 mov DWORD PTR [pending_at],0
 mov DWORD PTR [trace_enters],0
 mov DWORD PTR [trace_leaves],0
 mov DWORD PTR [boom_network_init_ready],0
 mov DWORD PTR [ni_inet0_cache+8],0
 mov DWORD PTR [ni_inet4_cache+8],0
 mov DWORD PTR [ni_inet6_cache+8],0
 lea rdi,clone_pool
 lea rsi,boom_network_init_pool
 mov ecx,8
 rep movsq
 mov rsi,QWORD PTR [clone_pool+16]
 lea rdi,clone_classes
 mov ecx,8
 rep movsq
 mov rsi,QWORD PTR [clone_pool+24]
 lea rdi,clone_fields
 mov ecx,36
 rep movsq
 mov rsi,QWORD PTR [clone_pool+32]
 lea rdi,clone_ctors
 mov ecx,6
 rep movsq
 mov rsi,QWORD PTR [clone_pool+40]
 lea rdi,clone_stages
 mov ecx,12
 rep movsq
 lea rax,clone_classes
 mov QWORD PTR [clone_pool+16],rax
 lea rax,clone_fields
 mov QWORD PTR [clone_pool+24],rax
 lea rax,clone_ctors
 mov QWORD PTR [clone_pool+32],rax
 lea rax,clone_stages
 mov QWORD PTR [clone_pool+40],rax
 ret
test_reset ENDP
test_store PROC
 mov DWORD PTR [r14+4],eax
 mov eax,DWORD PTR [test_context]
 mov DWORD PTR [r14+8],eax
 mov eax,DWORD PTR [test_context+12]
 mov DWORD PTR [r14+12],eax
 mov rax,QWORD PTR [test_context+16]
 mov QWORD PTR [r14+16],rax
 mov eax,DWORD PTR [boom_network_init_ready]
 mov DWORD PTR [r14+24],eax
 mov eax,DWORD PTR [ni_inet0_cache+8]
 mov DWORD PTR [r14+28],eax
 mov eax,DWORD PTR [ni_inet4_cache+8]
 mov DWORD PTR [r14+32],eax
 mov eax,DWORD PTR [ni_inet6_cache+8]
 mov DWORD PTR [r14+36],eax
 mov eax,DWORD PTR [class_calls]
 mov DWORD PTR [r14+40],eax
 mov eax,DWORD PTR [trace_enters]
 mov DWORD PTR [r14+44],eax
 mov eax,DWORD PTR [trace_leaves]
 mov DWORD PTR [r14+48],eax
 mov rax,QWORD PTR [test_context+24]
 mov QWORD PTR [r14+56],rax
 ret
test_store ENDP
test_entry PROC FRAME
 sub rsp,104
 .allocstack 104
 .endprolog
'''
    for c in cases:
        header+=f' lea r14,test_report+16+{64*c["id"]}\n mov DWORD PTR [r14],{c["id"]}\n call test_reset\n'+c['setup']+' lea rcx,test_context\n xor edx,edx\n'
        if c['route']=='entry':header+=' call boom_m52093\n'
        elif c['route'].startswith('inet'):header+=' call boom_m'+str(q['natives'][int(c['route'][4:])+1]['method'])+'\n'
        else:header+=(' xor ecx,ecx\n'if c['route']=='null'else'')+' lea r8,clone_pool\n xor r9d,r9d\n call boom_network_interface_init\n'
        header+=' call test_store\n'
    header+=f''' lea rcx,test_filename
 mov edx,040000000h
 xor r8d,r8d
 xor r9d,r9d
 mov QWORD PTR [rsp+32],2
 mov QWORD PTR [rsp+40],080h
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je test_fatal
 mov r15,rax
 mov rcx,rax
 lea rdx,test_report
 mov r8d,{16+64*len(cases)}
 lea r9,test_written
 mov QWORD PTR [rsp+32],0
 call WriteFile
 test eax,eax
 jz test_fatal
 mov rcx,r15
 call CloseHandle
 xor ecx,ecx
 call ExitProcess
test_fatal:
 mov ecx,93
 call ExitProcess
test_entry ENDP
END
'''
    asm=out/'peer.asm';obj=out/'peer.obj';exe=out/'network-init.exe';asm.write_text(header,encoding='utf8',newline='\n');commands=[[str(A.checked(assembler)),'/nologo','/c','/Fo'+str(obj),str(asm)],[str(A.checked(linker)),'/NOLOGO','/MACHINE:X64','/NODEFAULTLIB','/SUBSYSTEM:CONSOLE','/ENTRY:test_entry','/OUT:'+str(exe),str(obj),str(A.checked(unit['object'])),str(A.checked(runtime_lib)),str(A.checked(kernel32))]]
    for index,cmd in enumerate(commands):
        with(out/('build-'+str(index)+'.log')).open('xb')as log:r=subprocess.run(cmd,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,('build',index)
    (out/'boom-runtime.dll').hardlink_to(A.checked(runtime))
    with(out/'run.log').open('xb')as log:r=subprocess.run([str(exe)],cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=30,creationflags=subprocess.CREATE_NO_WINDOW)
    assert r.returncode==0,r.returncode
    raw=(out/'report.bin').read_bytes();assert struct.unpack_from('<4I',raw)==(0x4e495454,1,len(cases),64)and len(raw)==16+64*len(cases);rows=[]
    for c in cases:
        row=struct.unpack_from('<16I',raw,16+64*c['id']);pending=row[4]|row[5]<<32
        assert row[:4]==(c['id'],0,c['kind'],0)and pending==c['pending']and row[6:10]==(c['ready'],*c['caches'])and row[10]==c['calls'],(c['name'],row)
        entered=int(c['route']=='entry'or c['route'].startswith('inet'));assert row[11:13]==(entered,entered)and row[14:16]==(0x11223344,0),(c['name'],row)
        rows.append(dict(name=c['name'],observed=list(row)))
    retirement=read(source['retirement']);assert F.Z.restore(A.checked(retirement['assembly']).read_text(encoding='utf8'),retirement)==old
    inputs=[mr,sr,qr,summary_ref,source['previous_source'],unit['assembly'],unit['object'],unit['canonical_assembly'],unit['canonical_object'],runtime,runtime_lib,assembler,linker,kernel32,A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),q['retained_Trace']['assembly'],q['previous_diagnostics']['assembly'],*replay['inputs']]
    for ref in inputs:A.checked(ref)
    receipt=save(out/'verification.json',dict(verified=True,Source=sr,paired_machine=mr,source_refusals=rejected,controlled_Class_and_Trace_peer_cases=rows,real_frozen_Inet_cache_ASM=True,production_native_object_identical_across_tests=True,constructors_not_called=True,JNI_or_JVM_used=False,EXE=A.artifact(exe),report=A.artifact(out/'report.bin'),peer_assembly=A.artifact(asm),peer_object=A.artifact(obj),game_started=False,full_game_ready=False,inputs=inputs,inputs_before_after_equal=True))
    print(json.dumps(dict(verified=True,receipt=receipt,native_cases=len(cases),Source_refusals=len(rejected))),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('machine','batch-summary','references','runtime','runtime-import','assembler','linker','kernel32','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
