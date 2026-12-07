"""Run unchanged property ASM against real Windows and controlled API peers.

Heap, shared ASM error helper, snapshots and Winsock platform are production
objects/source. Java Class/constructors/String/Throwable publication are
instrumented peers here; original Java execution requires the actual Main image.
"""
from pathlib import Path
import argparse,importlib.util,json,ctypes as C,subprocess,struct,copy
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('niqp_tests_Source',ROOT/'scripts/network-interface-properties-source.py');G=load('niqp_tests_managed_peers',ROOT/'tests/network_interface_objects_native.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def save(path,value):
    with path.open('x',encoding='utf8')as f:json.dump(value,f,indent=2);f.write('\n')
    return A.artifact(path)

def fixture(p,shared,controlled):
    text=G.peers(shared);assert text.endswith('END\n');text=text[:-4]+'.data\nALIGN 8\nPUBLIC boom_builtin_net_pool\nboom_builtin_net_pool DWORD 04D54454Eh,2\n QWORD 0\n DWORD 0,0,0,0,0,0,0,0\n QWORD 0,0,0\n DWORD 0,0\n'
    for n in p['natives']:text+=f'PUBLIC boom_trace_method{n["method"]}\nboom_trace_method{n["method"]} QWORD 0\n'
    if controlled:text+='''PUBLIC test_if_row
test_if_row BYTE 1352 DUP(0)
PUBLIC test_status
test_status DWORD 0
PUBLIC test_os_calls
test_os_calls DWORD 0
PUBLIC test_seen_index
test_seen_index DWORD 0
PUBLIC test_bad_row_input
test_bad_row_input DWORD 0
.code
PUBLIC GetIfEntry2
GetIfEntry2 PROC
 inc DWORD PTR [test_os_calls]
 mov eax,DWORD PTR [rcx+8]
 mov DWORD PTR [test_seen_index],eax
 xor edx,edx
niqp_fake_zero_loop:
 cmp edx,1352
 jae niqp_fake_status
 cmp edx,8
 jb niqp_fake_zero_byte
 cmp edx,12
 jb niqp_fake_zero_next
niqp_fake_zero_byte:
 cmp BYTE PTR [rcx+rdx],0
 jne niqp_fake_bad
niqp_fake_zero_next:
 inc edx
 jmp niqp_fake_zero_loop
niqp_fake_status:
 mov eax,DWORD PTR [test_status]
 test eax,eax
 jnz niqp_fake_done
 xor edx,edx
 lea r8,test_if_row
niqp_fake_copy:
 cmp edx,1352
 jae niqp_fake_done
 mov al,BYTE PTR [r8+rdx]
 mov BYTE PTR [rcx+rdx],al
 inc edx
 jmp niqp_fake_copy
niqp_fake_bad:
 inc DWORD PTR [test_bad_row_input]
 mov eax,13
 ret
niqp_fake_done:
 xor eax,eax
 mov edx,DWORD PTR [test_status]
 mov eax,edx
 ret
GetIfEntry2 ENDP
'''
    return text+'END\n'

def run(args):
    mr=A.artifact(args.machine);machine=read(mr);sr=machine['Source'];source=read(sr);nr=source['native_Source'];p=read(nr);shared_ref=source['shared_original_object_Source'];shared=read(shared_ref);units={u['role']:u for u in machine['units']};unit=units['NetworkInterface-Windows-properties-native'];error_unit=units['NetworkInterface-Windows-objects-native'];assert A.checked(unit['assembly']).read_text(encoding='utf8')==F.assembly(p,shared)and A.checked(error_unit['assembly']).read_text(encoding='utf8')==F.export_error(A.checked(p['shared_owner']['assembly']).read_text(encoding='utf8'),shared)and unit['complete_COFF_equal']and error_unit['complete_COFF_equal'];abi=read(p['SDK_ABI']);model=read(abi['layout']);assert model==p['SDK_layout'];snapshot_ref=A.artifact(args.snapshot_machine);snapshot=read(snapshot_ref)['unit'];runtime=A.artifact(args.runtime);runtime_lib=A.artifact(args.runtime.with_suffix('.lib'));out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    summary=read(p['batch_summary']);selection=read(p['original_Source']);trace=A.checked(p['retained_Trace']['assembly']).read_text(encoding='utf8');diagnostics=A.checked(p['previous_diagnostics']['assembly']).read_text(encoding='utf8');oldasm=A.checked(p['shared_owner']['assembly']).read_text(encoding='utf8');base=(summary,p['original_Class'],selection,trace,diagnostics,model,shared,shared_ref,oldasm,A.checked(p['reference_C']));assert F.qualify(*base)['natives']==p['natives'];rejected=[]
    for label,key,value in(('row stride','MIB_IF_ROW2.bytes',1360),('Type offset','MIB_IF_ROW2.Type',1132),('MAC bound','MIB_IF_ROW2.PhysicalAddress_bytes',33),('wrong loopback enum','IF_TYPE_SOFTWARE_LOOPBACK',6),('boolean field','NET_IF_ADMIN_STATUS_UP',True),('bad index offset','MIB_IF_ROW2.InterfaceIndex',4)):
        bad=dict(model);bad[key]=value
        try:F.validate_abi(bad)
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    original=F.A.original_class;cache={}
    def cached(s,h):
        key=h['origin']['sha256']
        if key not in cache:cache[key]=original(s,h)
        return cache[key]
    F.A.original_class=cached
    for label,index,alter in[
        ('foreign loader',1,lambda v:v['origin'].update(loader='application')),
        ('missing original inventory',1,lambda v:v['method_ids'].pop()),
        ('already admitted property',2,lambda v:v['selected_runtime_provider_natives'].update({str(p['natives'][2]['method']):{}})),
        ('changed original constructor',2,lambda v:v['selected_methods'][str(shared['constructors'][4]['method'])].update(code_sha256='0'*64))]:
        bad=list(base);bad[index]=copy.deepcopy(bad[index]);alter(bad[index])
        try:F.qualify(*bad)
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    F.A.original_class=original
    try:F.export_error(oldasm+'\n; changed\n',shared)
    except ValueError:rejected.append('changed complete shared helper Source')
    else:raise AssertionError('Accepted changed shared Source')
    with(out/'SDK-replay.json').open('xb')as log:r=subprocess.run([str(A.checked(abi['probe_EXE']))],stdout=log,stderr=subprocess.STDOUT,timeout=20,creationflags=subprocess.CREATE_NO_WINDOW)
    assert r.returncode==0 and json.loads((out/'SDK-replay.json').read_bytes())==model
    platform=ROOT/'native/providers/builtin_net_platform.asm.inc';platform_asm=out/'platform.asm';platform_asm.write_text('option casemap:none\n'+platform.read_text(encoding='utf8')+'\nEND\n',encoding='utf8',newline='\n');images=[];toolrefs=[A.artifact(x)for x in(args.assembler,args.linker,args.kernel32,args.winsock,args.iphelper)];exports=['boom_network_interface_property','boom_network_properties_pool,DATA','boom_builtin_net_pool,DATA','boom_builtin_net_platform_start','boom_builtin_net_platform_close','boom_heap_ptr,DATA','boom_network_init_ready,DATA','test_calls,DATA','test_fail_at,DATA']
    for name in('real','controlled'):
        folder=out/name;folder.mkdir();asm=folder/'peers.asm';asm.write_text(fixture(p,shared,name=='controlled'),encoding='utf8',newline='\n');objects=[]
        for i,input_asm in enumerate((platform_asm,asm)):
            obj=folder/('part'+str(i)+'.obj');objects.append(obj)
            with(folder/('assemble-'+str(i)+'.log')).open('xb')as log:r=subprocess.run([str(args.assembler),'/nologo','/c','/Fo'+str(obj),str(input_asm)],stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
            assert r.returncode==0,(name,'assemble',i)
        dll=folder/'properties.dll';more=['test_if_row,DATA','test_status,DATA','test_os_calls,DATA','test_seen_index,DATA','test_bad_row_input,DATA']if name=='controlled'else[];cmd=[str(args.linker),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),str(A.checked(unit['object'])),str(A.checked(error_unit['object'])),str(A.checked(snapshot['object'])),*[str(o)for o in objects],str(A.checked(runtime_lib)),str(args.kernel32),str(args.winsock),str(args.iphelper)]+['/EXPORT:'+n for n in exports+more]
        with(folder/'link.log').open('xb')as log:r=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(name,'link');images.append(dict(name=name,DLL=A.artifact(dll),fixture_assembly=A.artifact(asm),fixture_objects=[A.artifact(o)for o in objects]))
    (out/'boom-runtime.dll').hardlink_to(A.checked(runtime));rt=C.WinDLL(str(out/'boom-runtime.dll'));U=C.c_uint32;Q=C.c_uint64;V=C.c_void_p;reports=[]
    def proc(dll,name,result,*types):f=getattr(dll,name);f.restype,f.argtypes=result,types;return f
    create=proc(rt,'boom_heap_create',V,Q);destroy=proc(rt,'boom_heap_destroy',U,V);alloc=proc(rt,'boom_heap_alloc',V,V,Q,U,Q);contains=proc(rt,'boom_heap_contains',U,V,V)
    def at(ptr,off=0,fmt='<I'):return struct.unpack(fmt,C.string_at(ptr+off,struct.calcsize(fmt)))[0]
    msg_offset=next(f['offset']for l in shared['layouts']if l['name']=='java/net/SocketException'for f in l['candidate']['fields']if f['member']['name']=='detailMessage')
    def message(ctx):ptr=at(ctx[2],msg_offset,'<Q');return C.string_at(ptr+8,at(ptr)*2).decode('utf-16le')
    def attach(record):
        image=C.WinDLL(str(A.checked(record['DLL'])));call=proc(image,'boom_network_interface_property',Q,V,V,V,U);start=proc(image,'boom_builtin_net_platform_start',U,V,U);close=proc(image,'boom_builtin_net_platform_close',U,V);pool=(Q*30).in_dll(image,'boom_network_properties_pool');net=(U*20).in_dll(image,'boom_builtin_net_pool');heap=Q.in_dll(image,'boom_heap_ptr');ready=U.in_dll(image,'boom_network_init_ready');ticks=U.in_dll(image,'test_calls');fail=U.in_dll(image,'test_fail_at');heap.value=create(1<<20);assert heap.value;assert start(C.addressof(net),0)==0;return image,call,close,pool,net,heap,ready,ticks,fail
    def invoke(call,pool,net,operation,index,ctx=None):
        if ctx is None:ctx=(Q*4)(123<<32,456,0,0)
        argv=(Q*3)(0,index,index);before_users=net[5];result=call(ctx,argv,C.addressof(pool),operation);assert net[5]==before_users==0;return result,ctx
    def compare(call,pool,net,heap,operation,row,index):
        result,ctx=invoke(call,pool,net,operation,index);assert at(C.addressof(ctx))==0 and ctx[2]==0 and ctx[0]==123<<32 and ctx[1]==456
        m=model
        if operation==0:expected=int(at(row,m['MIB_IF_ROW2.AdminStatus'])==m['NET_IF_ADMIN_STATUS_UP']and at(row,m['MIB_IF_ROW2.OperStatus'])==m['IfOperStatusUp'])
        elif operation==1:expected=int(at(row,m['MIB_IF_ROW2.AccessType'])==m['NET_IF_ACCESS_POINT_TO_POINT'])
        elif operation==2:expected=int(at(row,m['MIB_IF_ROW2.Type'])==m['IF_TYPE_SOFTWARE_LOOPBACK'])
        elif operation==4:expected=at(row,m['MIB_IF_ROW2.Mtu'],'<i')&0xffffffffffffffff
        elif operation==5:expected=1
        else:
            n=at(row,m['MIB_IF_ROW2.PhysicalAddressLength']);assert n<=m['MIB_IF_ROW2.PhysicalAddress_bytes']
            if not n:assert result==0;return
            assert result and contains(heap.value,result)==1 and at(result,-8,'<Q')==264 and at(result,-16,'<Q')==n and at(result,-20)==0 and C.string_at(result,n)==C.string_at(row+m['MIB_IF_ROW2.PhysicalAddress'],n);return
        assert result==expected,(operation,result,expected)
    for record in images:
        image,call,close,pool,net,heap,ready,ticks,fail=attach(record);cases=[]
        if record['name']=='real':
            api=C.WinDLL('iphlpapi.dll');get_table=proc(api,'GetIfTable2',U,V);free=proc(api,'FreeMibTable',None,V);get_entry=proc(api,'GetIfEntry2',U,V);table=V();assert get_table(C.byref(table))==0
            try:
                count=at(table.value);assert count<=65536
                for i in range(count):
                    index=at(table.value+8+i*model['MIB_IF_ROW2.bytes'],model['MIB_IF_ROW2.InterfaceIndex']);row=C.create_string_buffer(1352);struct.pack_into('<I',row,model['MIB_IF_ROW2.InterfaceIndex'],index);assert get_entry(row)==0
                    for operation in range(6):compare(call,pool,net,heap,operation,C.addressof(row),index)
                cases.append(dict(case='all_real_interfaces_six_queries_against_independent_Windows_rows',interfaces=count,queries=count*6,passed=True,private_MACs_names_and_indices_recorded=False))
            finally:free(table)
            result,ctx=invoke(call,pool,net,2,0xffffffff);assert result==0 and at(C.addressof(ctx))==16 and ctx[2]and message(ctx).startswith('GetIfEntry2: 0x');cases.append(dict(case='real_invalid_index_original_exception_path_with_controlled_Java_peers',passed=True))
        else:
            row=(C.c_ubyte*1352).in_dll(image,'test_if_row');rowptr=C.addressof(row);status=U.in_dll(image,'test_status');os_calls=U.in_dll(image,'test_os_calls');seen=U.in_dll(image,'test_seen_index');bad=U.in_dll(image,'test_bad_row_input')
            def write(key,value):struct.pack_into('<I',row,model['MIB_IF_ROW2.'+key],value)
            for admin,oper,access,typ,mtu,n in((1,1,3,24,1500,6),(2,1,2,6,0x80000000,0),(1,2,3,24,0xffffffff,32),(1,1,2,6,0,1)):
                C.memset(rowptr,0,1352)
                for key,value in(('AdminStatus',admin),('OperStatus',oper),('AccessType',access),('Type',typ),('Mtu',mtu),('PhysicalAddressLength',n)):write(key,value)
                raw=bytes(range(32));C.memmove(rowptr+model['MIB_IF_ROW2.PhysicalAddress'],raw,len(raw));before=os_calls.value
                for operation in range(6):compare(call,pool,net,heap,operation,rowptr,0xfedcba98);assert seen.value==0xfedcba98
                assert os_calls.value-before==5 and bad.value==0;cases.append(dict(case='controlled_property_predicates_MAC_bounds_and_signed_MTU',values=[admin,oper,access,typ,mtu,n],passed=True))
            for error in(2,5,87,0xffffffff):
                status.value=error
                for operation in range(5):result,ctx=invoke(call,pool,net,operation,42);assert result==0 and at(C.addressof(ctx))==16 and ctx[2]and message(ctx).startswith('GetIfEntry2: 0x'+format(error,'08X'));cases.append(dict(case='controlled_GetIfEntry2_failure',operation=operation,status=error,passed=True))
            status.value=0;write('PhysicalAddressLength',33);result,ctx=invoke(call,pool,net,3,42);assert result==0 and at(C.addressof(ctx))==16 and message(ctx).startswith('GetIfEntry2: 0x0000000D');cases.append(dict(case='malformed_OS_MAC_length_refused_before_copy',passed=True));write('PhysicalAddressLength',6)
            for step in(1,2,3):
                ticks.value=0;fail.value=step;status.value=5;result,ctx=invoke(call,pool,net,2,42);assert result==0 and at(C.addressof(ctx))==3 and ctx[2]==0;cases.append(dict(case='error_materialization_peer_failure_keeps_lease_balanced',step=step,passed=True))
            fail.value=0;status.value=0;destroy(heap.value);heap.value=create(4096);assert heap.value
            while alloc(heap.value,0,0,0x777):pass
            result,ctx=invoke(call,pool,net,3,42);assert result==0 and at(C.addressof(ctx))==3 and ctx[2]==0;cases.append(dict(case='real_assembly_heap_exhaustion_during_MAC_allocation',passed=True));destroy(heap.value);heap.value=create(1<<20);assert heap.value
            for operation in(0,6):
                ctx=(Q*4)();result=call(ctx,None,C.addressof(pool),operation);assert result==0 and at(C.addressof(ctx))==7 and net[5]==0;cases.append(dict(case='bad_argument_vector_or_operation_refused',operation=operation,passed=True))
            ctx=(Q*4)(0,0,0x1234,0);before=bytes(ctx);assert call(ctx,None,C.addressof(pool),2)==0 and bytes(ctx)==before;cases.append(dict(case='preexisting_pending_root_preserved',passed=True));ctx=(Q*4)(20,9,0,0);before=bytes(ctx);assert call(ctx,None,C.addressof(pool),2)==0 and bytes(ctx)==before;cases.append(dict(case='preexisting_error_preserved',passed=True));ready.value=0;result,ctx=invoke(call,pool,net,2,42);assert result==0 and at(C.addressof(ctx))==7;ready.value=2;cases.append(dict(case='unprepared_original_metadata_refused',passed=True))
        assert net[5]==0 and close(C.addressof(net))==0 and net[5]==net[6]==0;result,ctx=invoke(call,pool,net,2,42);assert result==0 and at(C.addressof(ctx))==16 and message(ctx).startswith('libnet lease: 0x');cases.append(dict(case='closed_libnet_owner_refused_without_GetIfEntry2',passed=True));destroy(heap.value);heap.value=0;reports.append(dict(name=record['name'],DLL=record['DLL'],cases=cases,all_leases_released=True,all_test_Winsock_references_closed=True))
    inputs=[mr,sr,nr,shared_ref,p['shared_owner']['assembly'],p['shared_owner']['object'],snapshot_ref,snapshot['object'],runtime,runtime_lib,p['SDK_ABI'],abi['layout'],abi['probe_EXE'],unit['assembly'],unit['object'],error_unit['assembly'],error_unit['object'],A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),A.artifact(G.__file__),A.artifact(platform),*toolrefs]
    for record in images:inputs.extend([record['DLL'],record['fixture_assembly'],*record['fixture_objects']])
    for r in inputs:A.checked(r)
    ref=save(out/'verification.json',dict(verified=True,Source=sr,paired_machine=mr,production_property_object=unit['object'],production_shared_error_object=error_unit['object'],runtime=runtime,Source_refusals=rejected,real_and_controlled=reports,all_leases_released=True,all_test_Winsock_references_closed=True,original_Java_constructors_executed=False,original_Main_executed=False,inputs=inputs,inputs_before_after_equal=True,full_game_ready=False));print(json.dumps(dict(verified=True,verification=ref,Source_refusals=len(rejected),cases=sum(len(r['cases'])for r in reports))),flush=True)

if __name__=='__main__':
    a=argparse.ArgumentParser()
    for k in('machine','snapshot-machine','runtime','assembler','linker','kernel32','winsock','iphelper','output'):a.add_argument('--'+k,type=Path,required=True)
    run(a.parse_args())
