"""Verify exact snapshot ASM with real IP Helper and controlled API failures.

This validates native tables/views/resource cleanup. It does not construct Java
objects or establish that the original getAll boundary has been implemented.
"""
from pathlib import Path
import argparse,importlib.util,json,ctypes as C,subprocess,copy,struct
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
F=load('netif_snapshot_tests_Source',ROOT/'scripts/windows-network-interface-source.py');A=F.A
def read(r):return json.loads(A.checked(r).read_bytes())
def save(path,value):
    with path.open('x',encoding='utf8')as f:json.dump(value,f,indent=2);f.write('\n')
    return A.artifact(path)
def run(args):
    mr=A.artifact(args.machine);machine=read(mr);unit=machine['unit'];sr=machine['Source'];source=read(sr);abi=read(source['SDK_ABI']);m=read(source['layout']);assert source['layout']==abi['layout']and A.checked(unit['assembly']).read_text(encoding='utf8')==F.snapshot_assembly(m)and unit['complete_COFF_equal']
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);rejected=[]
    for label,key,value in(('wrong pointer width','pointer_bytes',4),('wrong wchar width','wchar_bytes',4),('different aligned SDK description offset','MIB_IF_ROW2.Description',544),('different SDK row stride','MIB_IF_ROW2.bytes',1360),('unicast row padding removed','MIB_UNICASTIPADDRESS_TABLE.Table',4),('different IPv6 scope offset','SOCKADDR_IN6.sin6_scope_id',20),('wrong DAD filter','IpDadStatePreferred',1),('noninteger ABI field','MIB_IF_ROW2.InterfaceIndex',True)):
        bad=dict(m);bad[key]=value
        try:F.snapshot_assembly(bad)
        except(ValueError,KeyError):rejected.append(label)
        else:raise AssertionError('Accepted '+label)
    # Re-execute the pinned offsetof probe, rather than trusting a verified flag.
    with(out/'SDK-layout-replay.json').open('xb')as output,(out/'SDK-layout-replay.stderr.log').open('xb')as error:r=subprocess.run([str(A.checked(abi['probe_EXE']))],cwd=out,stdout=output,stderr=error,timeout=20,creationflags=subprocess.CREATE_NO_WINDOW)
    assert r.returncode==0 and json.loads((out/'SDK-layout-replay.json').read_bytes())==m
    platform=ROOT/'native/providers/builtin_net_platform.asm.inc';platform_asm=out/'platform.asm';platform_asm.write_text('option casemap:none\n'+platform.read_text(encoding='utf8')+'\nEND\n',encoding='utf8',newline='\n');fixture='''option casemap:none
.data
ALIGN 8
PUBLIC boom_builtin_net_pool
boom_builtin_net_pool DWORD 04D54454Eh,2
 QWORD 0
 DWORD 0,0,0,0,0,0,0,0
 QWORD 0,0,0
 DWORD 0,0
'''
    if_size=8+2*m['MIB_IF_ROW2.bytes'];uni_size=8+4*m['MIB_UNICASTIPADDRESS_ROW.bytes'];any_size=8+3*m['MIB_ANYCASTIPADDRESS_ROW.bytes']
    fault=fixture+f'''PUBLIC test_if_table
PUBLIC test_uni_table
PUBLIC test_any_table
PUBLIC test_errors
PUBLIC test_frees
PUBLIC test_bad_free
PUBLIC test_family
test_if_table BYTE {if_size} DUP(0)
ALIGN 8
test_uni_table BYTE {uni_size} DUP(0)
ALIGN 8
test_any_table BYTE {any_size} DUP(0)
test_errors DWORD 0,0,0,0
test_frees DWORD 0,0,0
test_bad_free DWORD 0
test_family DWORD 0
.code
PUBLIC GetIfTable2
GetIfTable2 PROC
 mov eax,DWORD PTR [test_errors]
 test eax,eax
 jnz fake_if_done
 lea rax,test_if_table
 mov QWORD PTR [rcx],rax
 xor eax,eax
fake_if_done:
 ret
GetIfTable2 ENDP
PUBLIC GetUnicastIpAddressTable
GetUnicastIpAddressTable PROC
 mov DWORD PTR [test_family],ecx
 mov eax,DWORD PTR [test_errors+4]
 test eax,eax
 jnz fake_uni_done
 lea rax,test_uni_table
 mov QWORD PTR [rdx],rax
 xor eax,eax
fake_uni_done:
 ret
GetUnicastIpAddressTable ENDP
PUBLIC GetAnycastIpAddressTable
GetAnycastIpAddressTable PROC
 cmp DWORD PTR [test_family],ecx
 jne fake_any_bad
 mov eax,DWORD PTR [test_errors+8]
 test eax,eax
 jnz fake_any_done
 lea rax,test_any_table
 mov QWORD PTR [rdx],rax
 xor eax,eax
 ret
fake_any_bad:
 mov eax,87
fake_any_done:
 ret
GetAnycastIpAddressTable ENDP
PUBLIC FreeMibTable
FreeMibTable PROC
 lea rax,test_if_table
 cmp rcx,rax
 je fake_free_if
 lea rax,test_uni_table
 cmp rcx,rax
 je fake_free_uni
 lea rax,test_any_table
 cmp rcx,rax
 je fake_free_any
 inc DWORD PTR [test_bad_free]
 ret
fake_free_if:
 inc DWORD PTR [test_frees]
 ret
fake_free_uni:
 inc DWORD PTR [test_frees+4]
 ret
fake_free_any:
 inc DWORD PTR [test_frees+8]
 ret
FreeMibTable ENDP
PUBLIC ConvertInterfaceLuidToNameW
ConvertInterfaceLuidToNameW PROC
 mov eax,DWORD PTR [test_errors+12]
 test eax,eax
 jnz fake_name_done
 cmp r8d,257
 jne fake_name_bad
 mov WORD PTR [rdx],07F51h
 mov WORD PTR [rdx+2],05361h
 mov WORD PTR [rdx+4],0
 xor eax,eax
 ret
fake_name_bad:
 mov eax,87
fake_name_done:
 ret
ConvertInterfaceLuidToNameW ENDP
END
'''
    assembler=A.artifact(args.assembler);linker=A.artifact(args.linker);kernel32=A.artifact(args.kernel32);winsock=A.artifact(args.winsock);iphelper=A.artifact(args.iphelper);images=[];exports=['boom_netif_snapshot_'+n for n in('open','addresses','close','interface','address_count','address')]+['boom_builtin_net_platform_'+n for n in('start','close')]+['boom_builtin_net_pool,DATA']
    for name,body in(('real',fixture+'END\n'),('controlled',fault)):
        folder=out/name;folder.mkdir();asm=folder/'fixture.asm';asm.write_text(body,encoding='utf8',newline='\n');objects=[]
        for i,input_asm in enumerate((platform_asm,asm)):
            obj=folder/('part'+str(i)+'.obj');objects.append(obj)
            with(folder/('assemble-'+str(i)+'.log')).open('xb')as log:r=subprocess.run([str(A.checked(assembler)),'/nologo','/c','/Fo'+str(obj),str(input_asm)],cwd=folder,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
            assert r.returncode==0,(name,'assemble',i)
        more=['test_if_table,DATA','test_uni_table,DATA','test_any_table,DATA','test_errors,DATA','test_frees,DATA','test_bad_free,DATA','test_family,DATA']if name=='controlled'else[];dll=folder/'snapshot.dll';cmd=[str(A.checked(linker)),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(dll),str(A.checked(unit['object'])),*[str(o)for o in objects],str(A.checked(kernel32)),str(A.checked(winsock))]+([str(A.checked(iphelper))]if name=='real'else[])+['/EXPORT:'+n for n in exports+more]
        with(folder/'link.log').open('xb')as log:r=subprocess.run(cmd,cwd=folder,stdout=log,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        assert r.returncode==0,(name,'link');images.append(dict(name=name,DLL=A.artifact(dll),peer_assembly=A.artifact(asm),peer_objects=[A.artifact(o)for o in objects]))
    U=C.c_uint32;Q=C.c_uint64;V=C.c_void_p;reports=[]
    def attach(record):
        image=C.WinDLL(str(A.checked(record['DLL'])))
        def proc(name,result,*args):f=getattr(image,name);f.restype,f.argtypes=result,args;return f
        return image,dict(start=proc('boom_builtin_net_platform_start',U,V,U),shutdown=proc('boom_builtin_net_platform_close',U,V),open=proc('boom_netif_snapshot_open',U,V,V),addresses=proc('boom_netif_snapshot_addresses',U,V),close=proc('boom_netif_snapshot_close',U,V),interface=proc('boom_netif_snapshot_interface',U,V,U,V),count=proc('boom_netif_snapshot_address_count',U,V,Q,V),address=proc('boom_netif_snapshot_address',U,V,Q,U,V)),(U*20).in_dll(image,'boom_builtin_net_pool')
    def owner():data=(Q*8)();C.cast(data,C.POINTER(U))[0]=0x5349464e;C.cast(data,C.POINTER(U))[1]=1;return data
    def at(ptr,offset,fmt):return struct.unpack(fmt,C.string_at(ptr+offset,struct.calcsize(fmt)))[0]
    def expected_addresses(data,luid):
        rows=[]
        for kind,ptr,stride,key_luid,prefix,dad in(('uni',data[4],m['MIB_UNICASTIPADDRESS_ROW.bytes'],m['MIB_UNICASTIPADDRESS_ROW.InterfaceLuid'],m['MIB_UNICASTIPADDRESS_ROW.OnLinkPrefixLength'],m['MIB_UNICASTIPADDRESS_ROW.DadState']),('any',data[5],m['MIB_ANYCASTIPADDRESS_ROW.bytes'],m['MIB_ANYCASTIPADDRESS_ROW.InterfaceLuid'],None,None)):
            for i in range(at(ptr,0,'<I')):
                p=ptr+8+i*stride
                if at(p,key_luid,'<Q')!=luid or(dad is not None and at(p,dad,'<I')not in(3,4)):continue
                family=at(p,0,'<H');assert family in(2,23);raw=C.string_at(p+(4 if family==2 else 8),4 if family==2 else 16);scope=0 if family==2 else at(p,24,'<I');rows.append((family,255 if prefix is None else at(p,prefix,'<B'),scope,raw))
        return rows[::-1]
    for record in images:
        image,f,net=attach(record);net_ptr=C.addressof(net);controlled=record['name']=='controlled';cases=[]
        if controlled:
            buffers={n:(C.c_ubyte*size).in_dll(image,'test_'+n+'_table')for n,size in(('if',if_size),('uni',uni_size),('any',any_size))};errors=(U*4).in_dll(image,'test_errors');frees=(U*3).in_dll(image,'test_frees');bad_free=U.in_dll(image,'test_bad_free')
            for b in buffers.values():C.memset(C.addressof(b),0,C.sizeof(b))
            def pack(name,offset,fmt,*values):data=struct.pack(fmt,*values);C.memmove(C.addressof(buffers[name])+offset,data,len(data))
            pack('if',0,'<I',2)
            for i,luid in enumerate((11,22)):
                base=8+i*m['MIB_IF_ROW2.bytes'];pack('if',base,'<QI',luid,i+3);desc=('desc'+str(i)+'\0').encode('utf-16le');C.memmove(C.addressof(buffers['if'])+base+m['MIB_IF_ROW2.Description'],desc,len(desc))
            uni=[(11,2,4,24,0,b'\x0a\x01\x02\x03'),(11,23,3,64,0x80000000,bytes(range(16))),(11,2,1,16,0,b'\x0a\x05\x06\x07'),(22,2,4,8,0,b'\x7f\0\0\1')];pack('uni',0,'<I',len(uni))
            for i,(luid,family,dad,prefix,scope,data)in enumerate(uni):
                base=8+i*80;pack('uni',base,'<H',family);pack('uni',base+32,'<Q',luid);pack('uni',base+60,'<B',prefix);pack('uni',base+64,'<I',dad);C.memmove(C.addressof(buffers['uni'])+base+(4 if family==2 else 8),data,len(data))
                if family==23:pack('uni',base+24,'<I',scope)
            anycast=[(11,23,7,bytes(reversed(range(16)))),(22,2,0,b'\xc0\0\x02\x01'),(11,2,0,b'\xc0\0\x02\x02')];pack('any',0,'<I',len(anycast))
            for i,(luid,family,scope,data)in enumerate(anycast):
                base=8+i*48;pack('any',base,'<H',family);pack('any',base+32,'<Q',luid);C.memmove(C.addressof(buffers['any'])+base+(4 if family==2 else 8),data,len(data))
                if family==23:pack('any',base+24,'<I',scope)
        for prefer in(0,1):
            assert f['start'](net_ptr,prefer)==0;data=owner();assert f['open'](C.byref(data),net_ptr)==0 and net[5]==1;du=C.cast(data,C.POINTER(U));assert du[2]==1 and du[3]==1 and data[3]!=0
            before=bytes(data);assert f['open'](C.byref(data),net_ptr)==87 and bytes(data)==before and net[5]==1
            assert f['addresses'](C.byref(data))==0 and du[2]==2 and du[14]==(0 if net[9]else 2);total=0
            for i in range(du[15]):
                view=(Q*69)();assert f['interface'](C.byref(data),i,C.byref(view))==0;v=C.cast(view,C.POINTER(U));native=data[3]+8+i*m['MIB_IF_ROW2.bytes'];assert v[0]==at(native,m['MIB_IF_ROW2.InterfaceIndex'],'<I')and view[2]==at(native,0,'<Q');description=C.string_at(view[3],v[2]*2);expected_description=C.string_at(native+m['MIB_IF_ROW2.Description'],(v[2]+1)*2);assert expected_description==description+b'\0\0'and v[1]<=256
                expected=expected_addresses(data,view[2]);count=U();assert f['count'](C.byref(data),view[2],C.byref(count))==0 and count.value==len(expected);total+=count.value
                for j,want in enumerate(expected):
                    address=(Q*4)();assert f['address'](C.byref(data),view[2],j,C.byref(address))==0;raw=bytes(address);got=(*struct.unpack_from('<3I',raw),raw[16:20]if want[0]==2 else raw[16:32]);assert got==want
                assert f['address'](C.byref(data),view[2],count.value,C.byref((Q*4)()))==259
            assert f['interface'](C.byref(data),du[15],C.byref((Q*69)()))==87
            interfaces=du[15];assert f['close'](C.byref(data))==0 and net[5]==0 and all(data[i]==0 for i in(1,2,3,4,5,7));assert f['close'](C.byref(data))==0
            cases.append(dict(preferIPv4Stack=prefer,interfaces=interfaces,accepted_addresses=total,full_original_order_and_bytes_equal=True,table_pointers_and_lease_cleared=True))
            assert f['shutdown'](net_ptr)==0 and net[4]==net[5]==net[6]==0 and net[12]==net[14]
        if controlled:
            for index,operation in enumerate(('GetIfTable2','GetUnicastIpAddressTable','GetAnycastIpAddressTable','ConvertInterfaceLuidToNameW')):
                for i in range(4):errors[i]=0
                for i in range(3):frees[i]=0
                errors[index]=5;assert f['start'](net_ptr,0)==0;data=owner();status=f['open'](C.byref(data),net_ptr)
                if index>0:assert status==0;status=f['addresses'](C.byref(data))
                if index==3:assert status==0;status=f['interface'](C.byref(data),0,C.byref((Q*69)()))
                assert status==5 and C.cast(data,C.POINTER(U))[12]==5;assert f['close'](C.byref(data))==0 and list(frees)==([0,0,0]if index==0 else[1,0,0]if index==1 else[1,1,0]if index==2 else[1,1,1])and bad_free.value==0 and net[5]==0
                cases.append(dict(error_API=operation,status=5,frees=list(frees),original_error_preserved=True,lease_released=True));assert f['close'](C.byref(data))==0 and f['shutdown'](net_ptr)==0
        reports.append(dict(**record,cases=cases,all_Winsock_references_closed=net[12]==net[14],production_snapshot_object_identical=True))
    inputs=[mr,sr,source['SDK_ABI'],source['layout'],abi['probe_EXE'],unit['assembly'],unit['object'],unit['canonical_object'],A.artifact(F.__file__),A.artifact(F.KERNEL),A.artifact(__file__),A.artifact(platform),assembler,linker,kernel32,winsock,iphelper,*abi['inputs']]
    for r in inputs:A.checked(r)
    ref=save(out/'verification.json',dict(verified=True,Source=sr,paired_machine=mr,rejected_SDK_models=rejected,real_and_controlled_native_cases=reports,independent_SDK_probe_replayed=True,original_address_filter_and_order_checked=True,IPv4_and_IPv6_raw_bytes_and_scope_checked=True,all_OS_tables_and_Winsock_leases_released=True,raw_host_interface_names_and_addresses_not_logged=True,Java_objects_constructed=False,original_getAll_boundary_implemented=False,full_game_ready=False,inputs=inputs,inputs_before_after_equal=True));print(json.dumps(dict(verified=True,receipt=ref,Source_refusals=len(rejected),cohorts=[dict(name=r['name'],cases=len(r['cases']))for r in reports])),flush=True)
if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    for name in('machine','assembler','linker','kernel32','winsock','iphelper','output'):cli.add_argument('--'+name,type=Path,required=True)
    run(cli.parse_args())
