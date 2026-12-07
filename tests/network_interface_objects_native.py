"""Exercise unchanged production getAll ASM with controlled Java/OS peers.

Real heap/object services and real Winsock ownership are used. Constructors,
Class initialization, String copy and Throwable publication are instrumented
peers, explicitly not evidence of original Java execution. The actual Main
image must separately prove those bindings and original constructor execution.
"""
from pathlib import Path
import argparse,importlib.util,json,ctypes as C,subprocess,struct,copy
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('netif_objects_test_Source',ROOT/'scripts/network-interface-objects-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def save(path,value):
    with path.open('x',encoding='utf8')as f:json.dump(value,f,indent=2);f.write('\n')
    return A.artifact(path)

def peers(p):
    ids={c['name']:c['id']for c in p['classes']};ls={r['class_id']:r['candidate']for r in p['layouts']};parts=['option casemap:none\nEXTERN boom_heap_alloc:PROC\nEXTERN boom_object_new:PROC\n.data\nALIGN 8\nPUBLIC boom_heap_ptr\nboom_heap_ptr QWORD 0\nPUBLIC boom_network_init_ready\nboom_network_init_ready DWORD 2\nPUBLIC test_calls\ntest_calls DWORD 0\nPUBLIC test_fail_at\ntest_fail_at DWORD 0\nPUBLIC test_ctor_counts\ntest_ctor_counts DWORD 5 DUP(0)\n']
    for name in('boom_java_platform_properties_pool','boom_runtime_type_map','boom_t4737','boom_trace_pool','boom_trace_method'+str(p['native']['method'])):parts.append('PUBLIC '+name+'\n'+name+' QWORD 0\n')
    for cid,l in ls.items():parts.append(f'ALIGN 8\nPUBLIC boom_layout{cid}\nboom_layout{cid} DWORD 04F424A43h,2\n QWORD {l["payload_bytes"]}\n DWORD {l["reference_prefix"]},{len(l["fields"])}\nPUBLIC boom_class{cid}\nboom_class{cid} QWORD 0\n')
    for t in p['arrays']:parts.append(f'ALIGN 8\nPUBLIC boom_t{t["id"]}\nboom_t{t["id"]} DWORD 054595045h,1,3,{t["id"]}\n')
    parts.append('''.code
test_tick PROC PRIVATE
 inc DWORD PTR [test_calls]
 mov eax,DWORD PTR [test_calls]
 cmp eax,DWORD PTR [test_fail_at]
 je test_tick_fail
 xor eax,eax
 ret
test_tick_fail:
 mov DWORD PTR [rcx],3
 mov eax,3
 ret
test_tick ENDP
PUBLIC boom_class_ensure32
boom_class_ensure32 PROC
 mov rcx,rdx
 jmp test_tick
boom_class_ensure32 ENDP
PUBLIC boom_trace_enter
boom_trace_enter PROC
 xor eax,eax
 ret
boom_trace_enter ENDP
PUBLIC boom_trace_leave
boom_trace_leave PROC
 xor eax,eax
 ret
boom_trace_leave ENDP
PUBLIC boom_exception_set32
boom_exception_set32 PROC
 mov DWORD PTR [rcx],16
 mov QWORD PTR [rcx+16],rdx
 mov eax,16
 ret
boom_exception_set32 ENDP
; This peer uses a length-prefixed UTF-16 record tagged 0x777, not Java String.
PUBLIC boom_java_property_copy
boom_java_property_copy PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 mov r12d,r9d
 call test_tick
 test eax,eax
 jnz test_string_zero
 mov rcx,QWORD PTR [boom_heap_ptr]
 lea edx,[r12*2+8]
 xor r8d,r8d
 mov r9d,0777h
 call boom_heap_alloc
 test rax,rax
 jz test_string_oom
 mov DWORD PTR [rax],r12d
 mov rdi,rax
 add rdi,8
 mov ecx,r12d
 rep movsw
 jmp test_string_done
test_string_oom:
 mov DWORD PTR [rbx],3
test_string_zero:
 xor eax,eax
test_string_done:
 add rsp,40
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_java_property_copy ENDP
''')
    holder=ids['java/net/InetAddress$InetAddressHolder'];holder6=ids['java/net/Inet6Address$Inet6AddressHolder'];off={k:v['offset']for k,v in p['fields'].items()};message=next(f['offset']for f in ls[ids['java/net/SocketException']]['fields']if f['member']['name']=='detailMessage')
    for i,ctor in enumerate(p['constructors']):
        uid=ctor['method'];body=f'''PUBLIC boom_m{uid}
boom_m{uid} PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 sub rsp,32
 .allocstack 32
 .endprolog
 mov rbx,rcx
 mov rsi,QWORD PTR [rdx]
 mov rdi,rdx
 inc DWORD PTR [test_ctor_counts+{i*4}]
 call test_tick
 test eax,eax
 jnz test_ctor{uid}_done
'''
        if i in(2,3):
            body+=f''' mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{holder}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz test_ctor{uid}_done
 mov QWORD PTR [rsi+{off['NIJ_INET_HOLDER']}],rax
 mov DWORD PTR [rax+{off['NIJ_HOLDER_FAMILY']}],{1 if i==2 else 2}
'''
        if i==3:
            body+=f''' mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{holder6}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz test_ctor{uid}_done
 mov QWORD PTR [rsi+{off['NIJ_INET6_HOLDER']}],rax
 mov rdi,rax
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov edx,16
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jnz test_ctor{uid}_bytes
 mov DWORD PTR [rbx],3
 jmp test_ctor{uid}_done
test_ctor{uid}_bytes:
 mov QWORD PTR [rdi+{off['NIJ_HOLDER6_IP']}],rax
'''
        if i==4:body+=f' mov rax,QWORD PTR [rdi+8]\n mov QWORD PTR [rsi+{message}],rax\n'
        body+=f'''test_ctor{uid}_done:
 xor eax,eax
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_m{uid} ENDP
''';parts.append(body)
    return ''.join(parts)+'END\n'

def run(args):
    mr=A.artifact(args.machine);machine=read(mr);sr=machine['Source'];source=read(sr);nr=source['native_Source'];p=read(nr);unit=next(u for u in machine['units']if u['role']=='NetworkInterface-Windows-objects-native');assert A.checked(unit['assembly']).read_text(encoding='utf8')==F.assembly(p)and unit['complete_COFF_equal'];smr=A.artifact(args.snapshot_machine);sm=read(smr);snap=sm['unit'];strf=A.artifact(args.snapshot_tests);st=read(strf);assert st['paired_machine']==smr and st['verified'];ospeer=next(r for r in st['real_and_controlled_native_cases']if r['name']=='controlled');runtime=A.artifact(args.runtime);runtime_lib=A.artifact(args.runtime.with_suffix('.lib'));out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    # Requalify from original class bytes, not a serialized verified flag.
    summary=read(p['batch_summary']);selection=read(p['original_Source']);trace=A.checked(p['retained_Trace']['assembly']).read_text(encoding='utf8');diagnostics=A.checked(p['previous_diagnostics']['assembly']).read_text(encoding='utf8');inspect=read(p['original_inspection']);base=(summary,p['classes'],p['layouts'],selection,trace,diagnostics,inspect['array_types'],A.checked(p['reference_C']));assert F.qualify(*base)['constructors']==p['constructors'];rejected=[]
    original=F.A.original_class;cache={}
    def cached(summary,host):
        key=host['origin']['sha256']
        if key not in cache:cache[key]=original(summary,host)
        return cache[key]
    F.A.original_class=cached
    for label,index,alter in[
        ('wrong loader',1,lambda v:v[0]['origin'].update(loader='application')),
        ('wrong layout offset',2,lambda v:v[0]['candidate']['fields'][0].update(offset=8)),
        ('missing constructor Code',3,lambda v:v['selected_methods'].pop(str(p['constructors'][1]['method']))),
        ('changed constructor Code identity',3,lambda v:v['selected_methods'][str(p['constructors'][2]['method'])].update(code_sha256='0'*64)),
        ('wrong array component',6,lambda v:next(t for t in v if t['name']=='[Ljava/net/NetworkInterface;').update(parent_component=5325)),
        ('wrong array loader',6,lambda v:next(t for t in v if t['name']=='[Ljava/net/InetAddress;').update(defining_loader='application')),
        ('native already provided',3,lambda v:v['selected_runtime_provider_natives'].update({str(p['native']['method']):{}})),
        ('incomplete original method inventory',1,lambda v:v[0]['method_ids'].pop())]:
        bad=list(base);bad[index]=copy.deepcopy(bad[index]);alter(bad[index])
        try:F.qualify(*bad)
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    F.A.original_class=original
    vc=args.assembler.resolve();linker=args.linker.resolve();fixture=out/'managed-peers.asm';fixture.write_text(peers(p),encoding='utf8',newline='\n');obj=out/'managed-peers.obj';inputs=[mr,sr,nr,smr,strf,runtime,runtime_lib,A.artifact(vc),A.artifact(linker),A.artifact(args.kernel32),A.artifact(args.winsock),A.artifact(args.iphelper),A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),unit['object'],snap['object'],ospeer['peer_assembly'],*ospeer['peer_objects']]
    for r in inputs:A.checked(r)
    with(out/'assemble.log').open('xb')as log:r=subprocess.run([str(vc),'/nologo','/c','/Fo'+str(obj),str(fixture)],stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
    assert r.returncode==0,'Inspect managed-peer assembly log';dll=out/'objects.dll';exports=['boom_network_interface_get_all','boom_network_objects_pool,DATA','boom_builtin_net_pool,DATA','boom_builtin_net_platform_start','boom_builtin_net_platform_close','boom_heap_ptr,DATA','boom_network_init_ready,DATA','test_calls,DATA','test_fail_at,DATA','test_ctor_counts,DATA','test_if_table,DATA','test_uni_table,DATA','test_any_table,DATA','test_errors,DATA','test_frees,DATA','test_bad_free,DATA']
    cmd=[str(linker),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),str(A.checked(unit['object'])),str(A.checked(snap['object'])),str(obj),*[str(A.checked(o))for o in ospeer['peer_objects']],str(A.checked(runtime_lib)),str(args.kernel32),str(args.winsock),str(args.iphelper)]+['/EXPORT:'+x for x in exports]
    with(out/'link.log').open('xb')as log:r=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
    assert r.returncode==0,'Inspect managed-peer link log';(out/'boom-runtime.dll').hardlink_to(A.checked(runtime));rt=C.WinDLL(str(out/'boom-runtime.dll'));image=C.WinDLL(str(dll));V=C.c_void_p;U=C.c_uint32;Q=C.c_uint64
    def proc(dll,name,result,*types):f=getattr(dll,name);f.restype,f.argtypes=result,types;return f
    heap_create=proc(rt,'boom_heap_create',V,Q);heap_destroy=proc(rt,'boom_heap_destroy',U,V);get=proc(image,'boom_network_interface_get_all',V,V,V,V,U);start=proc(image,'boom_builtin_net_platform_start',U,V,U);close=proc(image,'boom_builtin_net_platform_close',U,V);pool=(Q*30).in_dll(image,'boom_network_objects_pool');net=(U*20).in_dll(image,'boom_builtin_net_pool');netptr=C.addressof(net);calls=U.in_dll(image,'test_calls');fail=U.in_dll(image,'test_fail_at');ctors=(U*5).in_dll(image,'test_ctor_counts');errors=(U*4).in_dll(image,'test_errors');frees=(U*3).in_dll(image,'test_frees');ready=U.in_dll(image,'boom_network_init_ready');heapcell=Q.in_dll(image,'boom_heap_ptr');data={k:(C.c_ubyte*n).in_dll(image,'test_'+k+'_table')for k,n in(('if',2712),('uni',328),('any',152))};off={k:v['offset']for k,v in p['fields'].items()};reports=[]
    def at(ptr,n=0,fmt='<Q'):return struct.unpack(fmt,C.string_at(ptr+n,struct.calcsize(fmt)))[0]
    def pack(name,offset,fmt,*v):raw=struct.pack(fmt,*v);C.memmove(C.addressof(data[name])+offset,raw,len(raw))
    def reset(empty=False,bad_mask=False):
        if heapcell.value:heap_destroy(heapcell.value)
        heap=heap_create(8*1024*1024);assert heap;heapcell.value=heap;calls.value=fail.value=0;ready.value=2
        for buf in(data.values()):C.memset(C.addressof(buf),0,C.sizeof(buf))
        for i in range(3):frees[i]=0
        for i in range(4):errors[i]=0
        for i in range(5):ctors[i]=0
        pack('if',0,'<I',0 if empty else 2)
        for i,luid in enumerate((11,22)):
            base=8+1352*i;pack('if',base,'<QI',luid,i+3);desc=('desc'+str(i)+'\0').encode('utf-16le');C.memmove(C.addressof(data['if'])+base+542,desc,len(desc))
        uni=[(11,2,4,33 if bad_mask else 24,0,b'\x0a\x01\x02\x03'),(11,23,3,64,0x80000000,bytes(range(16))),(11,2,1,16,0,b'\x0a\x05\x06\x07'),(22,2,4,8,0,b'\x7f\0\0\1')];pack('uni',0,'<I',len(uni))
        for i,(luid,family,dad,prefix,scope,raw)in enumerate(uni):
            base=8+i*80;pack('uni',base,'<H',family);pack('uni',base+32,'<Q',luid);pack('uni',base+60,'<B',prefix);pack('uni',base+64,'<I',dad);C.memmove(C.addressof(data['uni'])+base+(4 if family==2 else 8),raw,len(raw))
            if family==23:pack('uni',base+24,'<I',scope)
        anycast=[(11,23,7,bytes(reversed(range(16)))),(22,2,0,b'\xc0\0\x02\x01'),(11,2,0,b'\xc0\0\x02\x02')];pack('any',0,'<I',len(anycast))
        for i,(luid,family,scope,raw)in enumerate(anycast):
            base=8+i*48;pack('any',base,'<H',family);pack('any',base+32,'<Q',luid);C.memmove(C.addressof(data['any'])+base+(4 if family==2 else 8),raw,len(raw))
            if family==23:pack('any',base+24,'<I',scope)
        return heap,uni,anycast
    def invoke():
        assert start(netptr,0)==0;ctx=(Q*4)();words=C.cast(ctx,C.POINTER(U));words[1],words[2]=123,456;result=get(ctx,None,C.addressof(pool),0);assert net[5]==0 and U.in_dll(image,'test_bad_free').value==0;assert close(netptr)==0 and net[5]==net[6]==0;return result,ctx
    def array(ptr,typ):assert ptr and at(ptr,-8)==typ and at(ptr,-20,'<I')*8==at(ptr,-16);return [at(ptr,i*8)for i in range(at(ptr,-20,'<I'))]
    def test_string(ptr):return C.string_at(ptr+8,at(ptr,0,'<I')*2).decode('utf-16le')
    heap,uni,anycast=reset();result,ctx=invoke();assert result and ctx[0]==(123<<32)and at(C.addressof(ctx),8,'<I')==456 and ctx[2]==0 and list(frees)==[1,1,1];nets=array(result,pool[23]);assert len(nets)==2
    for i,netobj in enumerate(nets):
        assert at(netobj,-8)==pool[9]and test_string(at(netobj,off['NIJ_NET_NAME']))=='网卡'and test_string(at(netobj,off['NIJ_NET_DISPLAY']))=='desc'+str(i)and at(netobj,off['NIJ_NET_INDEX'],'<I')==i+3
        addresses=array(at(netobj,off['NIJ_NET_ADDRESSES']),pool[24]);bindings=array(at(netobj,off['NIJ_NET_BINDINGS']),pool[25]);assert len(addresses)==len(bindings);assert array(at(netobj,off['NIJ_NET_CHILDREN']),pool[23])==[]
        expected=[(f,255,s,raw)for luid,f,s,raw in anycast if luid==i*11+11][::-1]+[(f,pre,s,raw)for luid,f,d,pre,s,raw in uni if luid==i*11+11 and d in(3,4)][::-1];assert len(addresses)==len(expected)
        for addr,binding,(family,prefix,scope,raw)in zip(addresses,bindings,expected):
            assert at(binding,-8)==pool[12]and at(binding,off['NIJ_BIND_ADDRESS'])==addr and at(binding,off['NIJ_BIND_MASK'],'<H')==(0 if prefix==255 else prefix)
            if family==2:
                assert at(addr,-8)==pool[15];holder=at(addr,off['NIJ_INET_HOLDER']);assert at(holder,off['NIJ_HOLDER_FAMILY'],'<I')==1 and at(holder,off['NIJ_HOLDER_ADDRESS'],'<I')==int.from_bytes(raw,'big');broadcast=at(binding,off['NIJ_BIND_BROADCAST'])
                if prefix==255:assert broadcast==0
                else:assert at(at(broadcast,off['NIJ_INET_HOLDER']),off['NIJ_HOLDER_ADDRESS'],'<I')==(int.from_bytes(raw,'big')|((1<<(32-prefix))-1))
            else:
                assert at(addr,-8)==pool[18];h=at(addr,off['NIJ_INET6_HOLDER']);assert C.string_at(at(h,off['NIJ_HOLDER6_IP']),16)==raw and at(h,off['NIJ_HOLDER6_SCOPE'],'<I')==scope and at(h,off['NIJ_HOLDER6_SCOPE_SET'],'<B')==int(0<scope<0x80000000)and at(h,off['NIJ_HOLDER6_SCOPE_IF'])==(netobj if scope else 0)and at(h,21,'<B')==0
    total=calls.value;assert all(n>0 for n in ctors[:4])and ctors[4]==0;reports.append(dict(case='mixed_IPv4_IPv6_anycast_DAD_and_signed_scope',passed=True,interfaces=len(nets),peer_callback_count=total,original_Java_peers=False))
    heap,_,_=reset(empty=True);result,ctx=invoke();assert result and array(result,pool[23])==[]and ctx[2]==0 and list(frees)==[1,1,1];reports.append(dict(case='empty_interface_table_typed_array',passed=True))
    for step in range(1,total+1):
        heap,_,_=reset();fail.value=step;result,ctx=invoke();assert not result and at(C.addressof(ctx),0,'<I')==3 and ctx[2]==0 and frees[0]==1 and frees[1]in(0,1)and frees[2]==frees[1];reports.append(dict(case='peer_allocation_or_Class_or_ctor_failure',step=step,passed=True,freed_tables=list(frees)))
    for step,label in enumerate(('GetIfTable2','GetUnicastIpAddressTable','GetAnycastIpAddressTable','ConvertInterfaceLuidToNameW','ConvertLengthToIpv4Mask')):
        heap,_,_=reset(bad_mask=step==4)
        if step<4:errors[step]=5
        result,ctx=invoke();assert not result and at(C.addressof(ctx),0,'<I')==16 and ctx[2]and ctors[4]==1;msg=next(f['offset']for l in p['layouts']if l['name']=='java/net/SocketException'for f in l['candidate']['fields']if f['member']['name']=='detailMessage');assert test_string(at(ctx[2],msg)).startswith(label+': 0x');assert list(frees)==([0,0,0]if step==0 else[1,0,0]if step==1 else[1,1,0]if step==2 else[1,1,1]);reports.append(dict(case='OS_failure_materialized_Throwable_with_controlled_peers',operation=label,passed=True,freed_tables=list(frees)))
    heap,_,_=reset();ready.value=0;ctx=(Q*4)();assert not get(ctx,None,C.addressof(pool),0)and at(C.addressof(ctx),0,'<I')==7 and net[5]==0;reports.append(dict(case='unprepared_original_metadata_refused',passed=True))
    heap_destroy(heapcell.value);heapcell.value=0
    for r in inputs:A.checked(r)
    ref=save(out/'verification.json',dict(verified=True,Source=sr,native_Source=nr,paired_machine=mr,snapshot_machine=smr,snapshot_native_tests=strf,production_object_unchanged=unit['object'],runtime=runtime,fixture_assembly=A.artifact(fixture),fixture_object=A.artifact(obj),DLL=A.artifact(dll),Source_refusals=rejected,cases=reports,all_snapshot_leases_and_tables_released=True,original_Java_constructors_executed=False,original_String_and_Throwable_services_executed=False,original_Main_executed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False));print(json.dumps(dict(verified=True,verification=ref,cases=len(reports),Source_refusals=len(rejected))),flush=True)

if __name__=='__main__':
    a=argparse.ArgumentParser()
    for k in('machine','snapshot-machine','snapshot-tests','runtime','assembler','linker','kernel32','winsock','iphelper','output'):a.add_argument('--'+k,type=Path,required=True)
    run(a.parse_args())
