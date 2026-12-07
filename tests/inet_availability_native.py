"""Check production query ASM with real Winsock/leases and controlled Class/Trace.

The library-load Boolean callback is source-replayed, not executed by these
controlled tests. Actual original Main observations are collected separately.
"""
from pathlib import Path
import argparse,importlib.util,json,copy,subprocess,ctypes as C
from concurrent.futures import ThreadPoolExecutor
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('inet_tests_Source',ROOT/'scripts/inet-availability-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def save(path,value):
    with path.open('x',encoding='utf8')as f:json.dump(value,f,indent=2);f.write('\n')
    return A.artifact(path)
class Context(C.Structure):_fields_=[('kind',C.c_uint32),('pc',C.c_uint32),('method',C.c_uint32),('depth',C.c_uint32),('pending',C.c_uint64),('opaque',C.c_uint64)]
def run(args):
    mr=A.artifact(args.machine);machine=read(mr);unit=next(u for u in machine['units']if u['role']=='InetAddress-availability-native');sr=machine['Source'];source=read(sr);qr=source['native_Source'];q=read(qr);summary_ref=A.artifact(args.batch_summary);summary=read(summary_ref);selection=read(source['previous_source']);trace=A.checked(q['retained_Trace']['assembly']).read_text(encoding='utf8');old=A.checked(q['previous_diagnostics']['assembly']).read_text(encoding='utf8');owner=q['retained_lifetime_owner'];library=read(q['library_metadata']);lifetime=A.checked(owner['assembly']).read_text(encoding='utf8')
    parameters=dict(summary=summary,host=q['original_Class'],boolean_host=q['original_Boolean_Class'],selection=selection,trace=trace,diagnostics=old,lifetime_Source=lifetime,library_meta=library,reference_c=A.checked(q['reference_C']))
    replay=F.qualify(**parameters);assert all(q[k]==v for k,v in replay.items())and A.checked(unit['assembly']).read_text(encoding='utf8')==F.assembly(replay)and unit['complete_COFF_equal']
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);rejected=[]
    def refuse(label,**changes):
        try:F.qualify(**dict(parameters,**changes))
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    bad=copy.deepcopy(q['original_Class']);bad['origin']['loader']='application';refuse('foreign native loader',host=bad)
    bad=copy.deepcopy(q['original_Class']);bad['origin']['sha256']='0'*64;refuse('changed native Class bytes',host=bad)
    bad=dict(selection,selected_runtime_provider_natives=dict(selection['selected_runtime_provider_natives'],**{'51842':q['natives'][1]}));refuse('already provided native',selection=bad)
    refuse('wrong original frame flags',trace=trace.replace('boom_trace_method51842 DWORD 51842,32\n','boom_trace_method51842 DWORD 51842,0\n',1))
    refuse('noncanonical stop',diagnostics=old.replace('PUBLIC boom_m51842\n','PUBLIC foreign_native\n',1))
    refuse('different whole library helper Source',lifetime_Source=lifetime.replace('call NLL_BOOLEAN_GET','call foreign_boolean_get',1))
    bad=dict(selection,selected_methods=dict(selection['selected_methods']));bad['selected_methods'].pop(str(q['Boolean_getBoolean']['method']));refuse('unselected original Boolean callback',selection=bad)
    bad=copy.deepcopy(library);target=next(m for m in bad['original_java']if m['name']=='getBoolean');target['code_sha256']='0'*64;refuse('changed Boolean Code',library_meta=bad)
    platform=ROOT/'native/providers/builtin_net_platform.asm.inc';platform_source=platform.read_text(encoding='utf8');assert lifetime.count(platform_source)==1
    platform_asm=out/'platform.asm';platform_asm.write_text('option casemap:none\n'+platform_source+'\nEND\n',encoding='utf8',newline='\n');fixture=out/'fixture.asm';fixture.write_text('''option casemap:none
PUBLIC boom_class5325
PUBLIC boom_trace_pool
PUBLIC boom_trace_method51841
PUBLIC boom_trace_method51842
PUBLIC boom_class_ensure32
PUBLIC boom_trace_enter
PUBLIC boom_trace_leave
PUBLIC boom_builtin_net_pool
.data
ALIGN 8
boom_class5325 BYTE 64 DUP(0)
boom_trace_pool BYTE 48 DUP(0)
boom_trace_method51841 DWORD 51841,32
 QWORD 0
 DWORD 0,5325
 QWORD 0
boom_trace_method51842 DWORD 51842,32
 QWORD 0
 DWORD 0,5325
 QWORD 0
boom_builtin_net_pool DWORD 04D54454Eh,2
 QWORD 0
 DWORD 0,0,0,0,0,0,0,0
 QWORD 0,0,0
 DWORD 0,0
.code
boom_class_ensure32 PROC
 xor eax,eax
 ret
boom_class_ensure32 ENDP
boom_trace_enter PROC
 xor eax,eax
 ret
boom_trace_enter ENDP
boom_trace_leave PROC
 xor eax,eax
 ret
boom_trace_leave ENDP
END
''',encoding='utf8',newline='\n')
    assembler=A.artifact(args.assembler);linker=A.artifact(args.linker);kernel32=A.artifact(args.kernel32);winsock=A.artifact(args.winsock);objects=[]
    for i,asm in enumerate((platform_asm,fixture)):
        obj=asm.with_suffix('.obj');objects.append(obj)
        with(out/('assemble-'+str(i)+'.log')).open('xb')as log:r=subprocess.run([str(A.checked(assembler)),'/nologo','/c','/Fo'+str(obj),str(asm)],cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,('assemble',i)
    dll=out/'inet-query.dll';exports=['boom_m51841','boom_m51842','boom_inet_availability_query','boom_builtin_net_platform_start','boom_builtin_net_platform_close','boom_builtin_net_platform_acquire','boom_builtin_net_platform_release','boom_inet_availability_pool,DATA','boom_builtin_net_pool,DATA'];command=[str(A.checked(linker)),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),*[str(p)for p in objects],str(A.checked(unit['object'])),str(A.checked(kernel32)),str(A.checked(winsock)),*['/EXPORT:'+name for name in exports]]
    with(out/'link.log').open('xb')as log:r=subprocess.run(command,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
    assert r.returncode==0,'link'
    image=C.WinDLL(str(dll));P=C.c_void_p;U=C.c_uint32
    def proc(name,result,*arguments):fn=getattr(image,name);fn.restype,fn.argtypes=result,arguments;return fn
    start=proc('boom_builtin_net_platform_start',U,P,U);close=proc('boom_builtin_net_platform_close',U,P);acquire=proc('boom_builtin_net_platform_acquire',U,P);release=proc('boom_builtin_net_platform_release',U,P);query=proc('boom_inet_availability_query',U,P,P,P,U);native=[proc('boom_m'+str(n['method']),U,P,P)for n in q['natives']];net=(U*20).in_dll(image,'boom_builtin_net_pool');net_addr=C.addressof(net);pool=(C.c_uint64*4).in_dll(image,'boom_inet_availability_pool');rows=[]
    def context():return Context(0,123,456,0,0,0x1122334455667788)
    def call(label,op,expected,kind=0,*,custom=None,ctx=None,entry=False):
        state=context()if ctx is None else ctx;before=bytes(state);before_users=net[5];startup=net[12]|net[13]<<32;result=native[op](C.byref(state),None)if entry else query(C.byref(state),None,C.byref(pool if custom is None else custom),op)
        assert result==expected and state.kind==kind and bytes(state)[4:]==before[4:]and net[5]==before_users and(net[12]|net[13]<<32)==startup,(label,result,state.kind,list(net))
        rows.append(dict(name=label,result=result,kind=state.kind,pending=state.pending,users_before_after=before_users,additional_Winsock_startups=0));return result
    call('uninitialized libnet owner',1,0,20)
    real=[]
    for prefer in(0,1):
        assert start(net_addr,prefer)==0;expected=tuple(net[8:10]);assert net[4]==net[6]==1 and net[7]==prefer and all(v in(0,1)for v in expected)and(not prefer or expected[1]==0)
        real.append(dict(preferIPv4Stack=prefer,IPv4=expected[0],IPv6=expected[1]))
        for op in(0,1):call('real owner native '+str(prefer)+'/'+str(op),op,expected[op],entry=True);call('repeat snapshot '+str(prefer)+'/'+str(op),op,expected[op])
        assert acquire(net_addr)==0 and close(net_addr)==170 and net[4]==1;call('query while another lease prevents unload '+str(prefer),1,expected[1]);assert release(net_addr)==0 and net[5]==0
        if prefer==0:
            def worker(index):
                state=context()
                for j in range(256):
                    op=(index+j)&1;value=native[op](C.byref(state),None);assert value==expected[op]and state.kind==state.depth==state.pending==0
                return 256
            with ThreadPoolExecutor(max_workers=16)as executor:concurrent_calls=sum(executor.map(worker,range(16)))
            assert concurrent_calls==4096 and net[5]==0 and net[4]==net[6]==1
            for label,index,value in(('invalid IPv4 boolean',8,2),('invalid IPv6 boolean',9,2),('invalid preference',7,2)):
                original=net[index];net[index]=value
                try:call(label,0,0,7)
                finally:net[index]=original
            old_prefer,old_v6=net[7],net[9];net[7],net[9]=1,1
            try:call('contradictory IPv4 preference and IPv6 result',1,0,7)
            finally:net[7],net[9]=old_prefer,old_v6
            for label,index,value in(('wrong query magic',0,0),('wrong query ABI',1,2),('wrong query count',2,3),('nonzero query reserved',3,1)):
                clone=(C.c_uint64*4)(*pool);C.cast(clone,C.POINTER(U))[index]=value;call(label,0,0,7,custom=clone)
            clone=(C.c_uint64*4)(*pool);clone[3]=1;call('nonzero pointer reserved',0,0,7,custom=clone)
            clone=(C.c_uint64*4)(*pool);clone[2]=0;call('null lifetime owner',0,0,7,custom=clone)
            call('unknown address family',2,0,7)
            state=context();state.kind=20;call('existing error preserved',0,0,20,ctx=state)
            state=context();state.pending=0x1234;call('existing pending exception preserved',0,0,ctx=state,entry=True)
            assert query(None,None,C.byref(pool),0)==0;rows.append(dict(name='null Context',result=0))
        assert close(net_addr)==0 and net[4]==net[5]==net[6]==0 and net[12]==net[14]
        call('closed libnet owner '+str(prefer),0,0,20)
    retirement=read(source['retirement']);assert F.Z.restore(A.checked(retirement['assembly']).read_text(encoding='utf8'),retirement)==old
    inputs=[mr,sr,qr,summary_ref,source['previous_source'],unit['assembly'],unit['object'],unit['canonical_assembly'],unit['canonical_object'],owner['assembly'],owner['object'],q['library_metadata'],q['reference_C'],A.artifact(platform),assembler,linker,kernel32,winsock,A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),*replay['inputs']]
    for ref in inputs:A.checked(ref)
    receipt=save(out/'verification.json',dict(verified=True,Source=sr,paired_machine=mr,Source_refusals=rejected,cases=rows,real_Winsock_platform_snapshots=real,controlled_Class_and_Trace_peers=True,real_source_equal_platform_ASM=True,concurrent_workers=16,concurrent_native_queries=concurrent_calls,all_query_leases_balanced=True,all_Winsock_owner_startups_closed=True,production_query_object_identical_across_tests=True,original_Boolean_callback_Source_checked_only=True,additional_query_Winsock_references=0,Test_DLL=A.artifact(dll),platform_assembly=A.artifact(platform_asm),platform_object=A.artifact(objects[0]),peer_assembly=A.artifact(fixture),peer_object=A.artifact(objects[1]),game_started=False,game_multicore_optimization_completed=False,full_game_ready=False,inputs=inputs,inputs_before_after_equal=True))
    print(json.dumps(dict(verified=True,receipt=receipt,cases=len(rows),Source_refusals=len(rejected),concurrent_queries=concurrent_calls)),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('machine','batch-summary','assembler','linker','kernel32','winsock','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
