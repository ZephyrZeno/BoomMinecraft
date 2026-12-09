"""Actual ASM resolver with real heap/RTTI/Throwable publication and OS query.

Java constructors/charset/concat are explicit controlled ABI peers. Original
Java execution still requires the separately linked, observed game entry.
"""
from pathlib import Path
import argparse
import concurrent.futures
import ctypes as C
import faulthandler
import importlib.util
import ipaddress
import json
import struct
import subprocess

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('resolver_managed_native_source',ROOT/'scripts/inet-resolver-managed-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F);A=F.A
Q=C.c_uint64;D=C.c_uint32


class Context(C.Structure):
    _fields_=[('kind',D),('pc',D),('uid',D),('depth',D),('pending',Q),('opaque',Q)]


class Addrinfo(C.Structure):
    _fields_=[('flags',D),('family',D),('socktype',D),('protocol',D),('length',Q),('canon',C.c_void_p),('address',C.c_void_p),('next',C.c_void_p)]


def fixture(proof):
    layouts={r['class_id']:r['candidate']for r in proof['layouts']};classes={r['id']:r for r in proof['classes']}
    array=proof['reference_array'];fields={k:r['offset']for k,r in proof['fields'].items()};shape=proof['string_shape']
    data=('option casemap:none\nEXTERN boom_heap_alloc:PROC\nEXTERN boom_object_new:PROC\n.data\nALIGN 8\n'
          'PUBLIC boom_heap_ptr\nboom_heap_ptr QWORD 0\nPUBLIC boom_network_init_ready\nboom_network_init_ready DWORD 0\n'
          'ALIGN 8\nPUBLIC boom_builtin_net_pool\nboom_builtin_net_pool DWORD 04D54454Eh,2\n QWORD 0\n'
          ' DWORD 0,0,0,0\n DWORD 0,0,0,0\n QWORD 0,0,0\n DWORD 0,0\n'
          'PUBLIC boom_trace_pool\nboom_trace_pool BYTE 48 DUP(0)\nPUBLIC test_charset_exception\ntest_charset_exception QWORD 0\n')
    data+='ALIGN 8\nPUBLIC boom_network_init_stages\nboom_network_init_stages LABEL BYTE\n'
    for i,row in enumerate(proof['init_stages']):data+=f' QWORD OFFSET boom_class{row["class_ids"][0]},OFFSET boom_class{row["class_ids"][1]},OFFSET test_init_cache{i}\n DWORD {row["family"]},0\n'
    for i,row in enumerate(proof['init_stages']):data+=f'test_init_cache{i} DWORD 052444149h,1,0,0\n QWORD 8 DUP(0)\n'
    for cid,clazz in classes.items():
        data+=f'ALIGN 8\nPUBLIC boom_class{cid},boom_t{cid}\nboom_class{cid} BYTE 64 DUP(0)\n'
        byname={c['name']:c for c in classes.values()};ancestors=[];parent=clazz['superclass']
        while parent in byname:
            ancestor=byname[parent];ancestors.append(ancestor['id']);parent=ancestor['superclass']
        if ancestors:data+=f'test_anc{cid} QWORD '+','.join('OFFSET boom_t'+str(v)for v in ancestors)+'\n'
        data+=f'boom_t{cid} DWORD 054595045h,1,{2 if clazz["access"]&512 else 1},0\n QWORD 0,'+('OFFSET test_anc'+str(cid)if ancestors else'0')+f'\n DWORD {len(ancestors)},0\n'
    for cid,layout in layouts.items():
        data+=f'ALIGN 8\nPUBLIC boom_layout{cid}\nboom_layout{cid} DWORD 04F424A43h,2\n QWORD {layout["payload_bytes"]}\n DWORD {layout["reference_prefix"]},{len(layout["fields"])}\n'
    data+=f'ALIGN 8\nPUBLIC boom_t{array["id"]}\nboom_t{array["id"]} DWORD 054595045h,1,3,0\n QWORD OFFSET boom_t{array["parent_component"]},0\n DWORD 0,0\n'
    data+='ALIGN 8\nPUBLIC boom_runtime_type_map\nboom_runtime_type_map DWORD 052545950h,2,'+str(len(layouts)+1)+',116108\n QWORD OFFSET test_type_rows,0,OFFSET test_type_slots\n DWORD 255,0\n'
    data+='test_type_slots QWORD 256 DUP(0)\ntest_type_rows LABEL BYTE\n'
    for cid,layout in layouts.items():
        data+=f' QWORD OFFSET boom_layout{cid},OFFSET boom_t{cid}\n DWORD {cid},0\n QWORD {layout["payload_bytes"]}\n DWORD {layout["reference_prefix"]},0\n'
    data+=f' QWORD OFFSET boom_t{array["id"]},OFFSET boom_t{array["id"]}\n DWORD {array["id"]},2\n QWORD 0\n DWORD 0,3\n'
    for row in proof['methods']:
        uid,cid=row['method'],row['class_id'];data+=f'PUBLIC boom_trace_method{uid}\nboom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n DWORD 0,{cid}\n QWORD 0\n'
    ctor=''
    for key,_,_ in F.RECORDS:
        r=proof['records'][key];uid=r['callback']['method'];suffix=str(uid)
        ctor+=f'''PUBLIC boom_m{uid}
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
 mov rsi,rdx
 mov rdi,QWORD PTR [rdx]
 mov DWORD PTR [rbx+4],995
 mov DWORD PTR [rbx+8],996
 mov eax,DWORD PTR [test_address_ctor_kind]
 mov DWORD PTR [rbx],eax
 mov rax,QWORD PTR [test_address_ctor_pending]
 mov QWORD PTR [rbx+16],rax
 mov eax,DWORD PTR [test_address_ctor_depth]
 add DWORD PTR [rbx+12],eax
 cmp DWORD PTR [rbx],0
 jne test_ctor{suffix}_done
 cmp QWORD PTR [rbx+16],0
 jne test_ctor{suffix}_done
'''
        if key in('ipv4','ipv6'):
            holder=proof['fields']['DNSM_HOST_NAME']['member']['owner']
            ctor+=f''' mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{holder}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz test_ctor{suffix}_done
 mov QWORD PTR [rdi+{fields['DNSM_HOLDER']}],rax
 mov DWORD PTR [rax+{fields['DNSM_FAMILY']}],{1 if key=='ipv4'else 2}
'''
            if key=='ipv6':
                holder6=proof['fields']['DNSM_IP']['member']['owner']
                ctor+=f''' mov rcx,QWORD PTR [boom_heap_ptr]
 lea rdx,boom_layout{holder6}
 mov r8,rbx
 call boom_object_new
 test rax,rax
 jz test_ctor{suffix}_done
 mov QWORD PTR [rdi+{fields['DNSM_HOLDER6']}],rax
 mov rsi,rax
 cmp QWORD PTR [test_allocate_ip],0
 je test_ctor{suffix}_done
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov edx,16
 xor r8d,r8d
 mov r9d,264
 call boom_heap_alloc
 test rax,rax
 jnz test_ctor{suffix}_ip
 mov DWORD PTR [rbx],3
 jmp test_ctor{suffix}_done
test_ctor{suffix}_ip:
 mov QWORD PTR [rsi+{fields['DNSM_IP']}],rax
'''
        else:
            message=next(f['offset']for f in r['layout']['candidate']['fields']if f['member']['name']=='detailMessage')
            ctor+=f' mov rax,QWORD PTR [rsi+8]\n mov QWORD PTR [rdi+{message}],rax\n'
        ctor+=f'''test_ctor{suffix}_done:
 xor eax,eax
 add rsp,32
 pop rdi
 pop rsi
 pop rbx
 ret
boom_m{uid} ENDP
'''
    hostname=(ROOT/'tests/fixtures/inet_local_hostname_peers.asm').read_text('utf8')
    for token,key in [('TEST_ENCODING_CALLBACK','encoding'),('TEST_CHARSET_CALLBACK','charset'),('TEST_CONSTRUCTOR_CALLBACK','constructor')]:hostname=hostname.replace(token,proof['callbacks'][key]['symbol'])
    hostname=hostname.replace(' mov QWORD PTR [rcx+16],011223344h',' mov DWORD PTR [rcx],16\n mov rax,QWORD PTR [test_charset_exception]\n mov QWORD PTR [rcx+16],rax')
    extra=(ROOT/'tests/fixtures/inet_resolver_managed_peers.asm').read_text('utf8')
    extra=extra.replace('TEST_GETBYTES_CALLBACK',proof['callbacks']['getBytes']['symbol']).replace('TEST_CONCAT_CALLBACK',proof['callbacks']['concat']['symbol'])
    whole=data+hostname+extra+'.code\n'+ctor
    whole=whole.replace('TEST_STRING_LAYOUT','boom_layout'+str(shape['class_id'])).replace('TEST_VALUE_OFFSET',str(shape['value_offset'])).replace('TEST_CODER_OFFSET',str(shape['coder_offset']))
    return whole,classes,layouts


def run(args):
    machine_ref=A.artifact(args.machine);machine=json.loads(A.checked(machine_ref).read_bytes());source=json.loads(A.checked(machine['source']).read_bytes());proof=json.loads(A.checked(source['definition']).read_bytes())
    managed,=[u for u in machine['units']if u['role']=='inet-resolver-managed-native'];core,=[u for u in machine['units']if u['role']=='inet-resolver-query-core']
    assert managed['complete_COFF_equal']and A.checked(managed['assembly']).read_text('utf8')==F.assembly(proof)
    for ref in source['inputs']:A.checked(ref)
    reference_ref=A.artifact(args.reference);reference=json.loads(A.checked(reference_ref).read_bytes());assert reference['verified'];reference_rows=json.loads(A.checked(reference['result']).read_bytes())['cases']
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    runtime=A.artifact(args.runtime);implib=A.artifact(args.runtime.with_suffix('.lib'));(out/'boom-runtime.dll').hardlink_to(A.checked(runtime))
    tool=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
    peers,classes,layouts=fixture(proof);platform=ROOT/'native/providers/builtin_net_platform.asm.inc'
    provider=ROOT/'tests/fixtures/inet_resolver_query_peers.asm';text=provider.read_text('utf8')
    marker=' mov ecx,DWORD PTR [test_os_error]\n';assert text.count(marker)==1;text=text.replace(marker,' call test_capture_hostname\n'+marker)
    # These are explicit controlled provider/lifetime projections, not game code.
    net=platform.read_text('utf8').replace('boom_builtin_net_platform_release','test_real_release')
    assert net.replace('test_real_release','boom_builtin_net_platform_release')==platform.read_text('utf8')
    assembly=out/'peers.asm';assembly.write_text(peers+net+text+'\nEND\n',encoding='utf8',newline='\n')
    old_names=['get_calls','get_status','name_length','terminate','jnu_calls','jnu_oop','jnu_kind','jnu_pending','jnu_opaque',
        'charset_calls','charset_fail','charset_kind','charset_marker','ctor_calls','ctor_kind','ctor_pending','ctor_array','ctor_charset',
        'fallback_valid','ensure_kind','enter_kind','leave_kind','enters','leaves','trace_bad','callback_depth']
    provider_names=['head','os_status','os_error','queries','provider_frees','alloc_fail','free_fail','allocations','frees','release_fail','service','real_alloc','real_free']
    new_names=['encoded_array','bytes_calls','bytes_receiver','bytes_charset','address_ctor_kind','address_ctor_pending','address_ctor_depth','concat_calls','concat_kind','allocate_ip','captured_length','charset_exception','init_calls','init_kind']
    variable_names=old_names+provider_names+new_names
    exports=managed['exports']+core['exports']+['boom_heap_ptr','boom_builtin_net_pool','boom_network_init_ready','boom_builtin_net_platform_start','boom_builtin_net_platform_close','boom_runtime_type_map','test_captured_hostname']
    exports+=['test_'+n for n in variable_names]+['boom_layout'+str(cid)for cid in layouts]+['boom_t'+str(cid)for cid in classes]+['boom_t'+str(proof['reference_array']['id'])]
    commands=[]
    for label,argv in [('assemble',[str(tool/'ml64.exe'),'/nologo','/c','/Fo'+str(out/'peers.obj'),str(assembly)]),
        ('link',[str(tool/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(out/'managed.dll'),str(out/'peers.obj'),str(A.checked(managed['object'])),str(A.checked(core['object'])),str(A.checked(implib)),*[str(A.checked(r))for r in source['libraries']]]+['/EXPORT:'+n for n in sorted(set(exports))])]:
        with(out/(label+'.log')).open('xb')as log:r=subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=90)
        assert r.returncode==0,'Inspect '+str(out/(label+'.log'));commands.append(dict(argv=argv,exit_code=0,CreateNoWindow=True))
    rt=C.WinDLL(str(out/'boom-runtime.dll'));dll=C.WinDLL(str(out/'managed.dll'));kernel=C.WinDLL('kernel32')
    for name,argtypes,result in [('boom_heap_create',[Q],C.c_void_p),('boom_heap_destroy',[C.c_void_p],D),('boom_heap_alloc',[C.c_void_p,Q,D,Q],C.c_void_p),
        ('boom_object_new',[C.c_void_p,C.c_void_p,C.c_void_p],C.c_void_p),('boom_runtime_type',[C.c_void_p,C.c_void_p,C.c_void_p],C.c_void_p)]:
        fn=getattr(rt,name);fn.argtypes,fn.restype=argtypes,result
    variables={n:Q.in_dll(dll,'test_'+n)for n in variable_names};variables['real_alloc'].value=C.cast(kernel.HeapAlloc,C.c_void_p).value;variables['real_free'].value=C.cast(kernel.HeapFree,C.c_void_p).value
    heap=Q.in_dll(dll,'boom_heap_ptr');netbuf=(C.c_ubyte*80).in_dll(dll,'boom_builtin_net_pool');pool=(C.c_ubyte*320).in_dll(dll,F.POOL);resources=(C.c_ubyte*32).in_dll(dll,'boom_inet_resolver_native_resources')
    type_map=(C.c_ubyte*48).in_dll(dll,'boom_runtime_type_map');layout_ptr={cid:C.addressof((C.c_ubyte*24).in_dll(dll,'boom_layout'+str(cid)))for cid in layouts}
    type_ptr={cid:C.addressof((C.c_ubyte*40).in_dll(dll,'boom_t'+str(cid)))for cid in list(classes)+[proof['reference_array']['id']]}
    service=getattr(dll,F.SERVICE);service.argtypes,service.restype=[C.c_void_p,C.c_void_p,C.c_void_p,D],C.c_void_p
    drain=dll.boom_inet_resolver_drain_resources;drain.argtypes,drain.restype=[C.c_void_p],D
    wrappers=[]
    for row in proof['methods']:
        fn=getattr(dll,'boom_m'+str(row['method']));fn.argtypes,fn.restype=[C.c_void_p,C.c_void_p],C.c_void_p;wrappers.append(fn)
    start,close=dll.boom_builtin_net_platform_start,dll.boom_builtin_net_platform_close;start.argtypes,start.restype=[C.c_void_p,D],D;close.argtypes,close.restype=[C.c_void_p],D
    shape=proof['string_shape'];fields={k:r['offset']for k,r in proof['fields'].items()};cases=[]
    def check(name,condition):assert condition,name;cases.append(name)
    def ctx():return Context(0,7001,7002,3,0,0x123456789)
    def string(text,wide=False):
        context=ctx();oop=rt.boom_object_new(heap.value,layout_ptr[shape['class_id']],C.byref(context));raw=text.encode('utf-16le',errors='surrogatepass')if wide or any(ord(c)>255 for c in text)else text.encode('latin1')
        coder=int(wide or any(ord(c)>255 for c in text));value=rt.boom_heap_alloc(heap.value,len(raw),0,264);assert oop and value and context.kind==0
        C.memmove(value,raw,len(raw));Q.from_address(oop+shape['value_offset']).value=value;C.c_uint8.from_address(oop+shape['coder_offset']).value=coder;return oop
    def array(raw):
        value=rt.boom_heap_alloc(heap.value,len(raw),0,264);assert value;C.memmove(value,raw,len(raw));return value
    def string_units(oop):
        assert oop and Q.from_address(oop-8).value==layout_ptr[shape['class_id']]
        value=Q.from_address(oop+shape['value_offset']).value;coder=C.c_uint8.from_address(oop+shape['coder_offset']).value;length=Q.from_address(value-16).value
        raw=C.string_at(value,length);return ''.join(f'{v:04x}'for v in raw)if coder==0 else raw.decode('utf-16le',errors='surrogatepass').encode('utf-16be',errors='surrogatepass').hex()
    def reset(encoding='UTF-8',encoded=b''):
        for name in old_names+new_names:
            if name not in ('real_alloc','real_free'):variables[name].value=0
        for name in('head','os_status','os_error','alloc_fail','free_fail','release_fail'):variables[name].value=0
        variables['allocate_ip'].value=1;variables['charset_marker'].value=0x12345678
        variables['jnu_oop'].value=string(encoding);variables['encoded_array'].value=array(encoded)
        npe=proof['records']['npe']['Class']['id'];context=ctx();variables['charset_exception'].value=rt.boom_object_new(heap.value,layout_ptr[npe],C.byref(context));assert variables['charset_exception'].value
        if encoding=='invalid-resolver-charset':variables['charset_fail'].value=1
    def invoke(host,policy=0,op=1,context=None,wrapped=False,binding=None):
        context=context or ctx();argv=(Q*3)(0,host,policy);result=wrappers[op](C.byref(context),argv)if wrapped else service(C.byref(context),argv,binding or C.addressof(pool),op)
        return result,context
    def exception(context,key,units=None):
        if context.kind!=16 or not context.pending:return False
        r=proof['records'][key];cid=r['Class']['id'];tag=Q.from_address(context.pending-8).value
        if tag!=layout_ptr[cid]:return False
        message=next(f['offset']for f in r['layout']['candidate']['fields']if f['member']['name']=='detailMessage')
        if units is not None and string_units(Q.from_address(context.pending+message).value)!=units:return False
        return True
    def provider(rows):
        nodes=[];storage=[]
        for family,data,scope in rows:
            raw=bytearray(16 if family==2 else 28);struct.pack_into('<H',raw,0,family)
            if family==2:raw[4:8]=data
            else:raw[8:24]=data;struct.pack_into('<I',raw,24,scope)
            addr=C.create_string_buffer(bytes(raw));storage.append(addr);nodes.append(Addrinfo(0,family,1,6,len(raw),None,C.addressof(addr),None))
        for i in range(len(nodes)-1):nodes[i].next=C.addressof(nodes[i+1])
        variables['head'].value=C.addressof(nodes[0])if nodes else 0;return nodes,storage
    def decoded(result,host):
        assert result and Q.from_address(result-8).value==type_ptr[proof['reference_array']['id']]
        count=D.from_address(result-20).value;assert Q.from_address(result-16).value==count*8;rows=[]
        for i in range(count):
            oop=Q.from_address(result+i*8).value;holder=Q.from_address(oop+fields['DNSM_HOLDER']).value
            assert Q.from_address(holder+fields['DNSM_HOST_NAME']).value==Q.from_address(holder+fields['DNSM_ORIGINAL_NAME']).value==host
            family=D.from_address(holder+fields['DNSM_FAMILY']).value
            if family==1:
                assert Q.from_address(oop-8).value==layout_ptr[proof['records']['ipv4']['Class']['id']]
                rows.append((2,D.from_address(holder+fields['DNSM_ADDRESS']).value.to_bytes(4,'big'),0,False))
            else:
                assert family==2 and Q.from_address(oop-8).value==layout_ptr[proof['records']['ipv6']['Class']['id']]
                holder6=Q.from_address(oop+fields['DNSM_HOLDER6']).value;ip=Q.from_address(holder6+fields['DNSM_IP']).value
                assert Q.from_address(ip-16).value==16 and Q.from_address(ip-8).value==264
                rows.append((23,C.string_at(ip,16),D.from_address(holder6+fields['DNSM_SCOPE']).value,bool(C.c_uint8.from_address(holder6+fields['DNSM_SCOPE_SET']).value)))
        return rows
    heap.value=rt.boom_heap_create(64*1024*1024);assert heap.value and start(C.byref(netbuf),0)==0
    parallel=0;reference_matches=0
    try:
        for row in reference_rows:
            if row['operation']=='jni':continue
            if row['operation']=='encode':
                text=bytes.fromhex(row['data']).decode('utf-16be',errors='surrogatepass');encoding=row['argument']
                encoded=bytes.fromhex(row['value'])if row['result_kind']=='bytes'else b'a\0b'
                reset(encoding,encoded);host=string(text);before=ctx();saved=bytes(before)
                result,context=invoke(host,context=before,wrapped=True)
                if row['result_kind']=='throw':
                    check('JNU strict encoding '+row['id'],not result and exception(context,'iae',row['message_units']))
                else:
                    captured=C.string_at(C.addressof((C.c_ubyte*8192).in_dll(dll,'test_captured_hostname')),variables['captured_length'].value)
                    check('JNU native bytes '+row['id'],result and bytes(context)==saved and captured==encoded and decoded(result,host)==[])
                if encoding=='invalid-resolver-charset':check('typed charset exception fallback '+row['id'],variables['charset_calls'].value==2 and variables['fallback_valid'].value==1)
            else:
                raw=bytes.fromhex(row['data']);reset('8859_1');host=string(raw.decode('latin1'));variables['os_status'].value=11001;variables['os_error'].value=int(row['argument'])
                result,context=invoke(host,wrapped=True)
                check('JNU error and MUTF8 message '+row['id'],not result and exception(context,'unknown',row['message_units']))
                check('throw preserves original origin '+row['id'],(context.pc,context.uid,context.depth,context.opaque)==(7001,7002,3,0x123456789))
            reference_matches+=1
        check('only three InetAddress families; NetworkInterface may remain uninitialized',variables['init_calls'].value==3
              and D.in_dll(dll,'boom_network_init_ready').value==0)
        v4=ipaddress.ip_address('192.0.2.5').packed;v6=ipaddress.ip_address('2001:db8::5').packed;policy=proof['query_policy']['flags']
        for op,chars,rows in [(0,0,[(2,v4,0)]),(1,0,[(23,v6,7),(2,v4,0),(23,v6,9)]),
            (1,policy['IPV4_FIRST'],[(23,v6,0xffffffff),(2,v4,0)]),(1,policy['IPV6_FIRST'],[(2,v4,0),(23,v6,0)])]:
            for allocate in (0,1):
                reset();variables['allocate_ip'].value=allocate;backing=provider(rows);host=string('node-01');before=ctx();saved=bytes(before);result,context=invoke(host,chars,op,before,True)
                expected=[];seen=set()
                for family,data,scope in rows:
                    if(family,data)not in seen:expected.append((family,data,scope if family==23 else 0,family==23 and 0<scope<0x80000000));seen.add((family,data))
                if chars&policy['IPV4_FIRST']:expected.sort(key=lambda r:r[0]!=2)
                elif chars&policy['IPV6_FIRST']:expected.sort(key=lambda r:r[0]!=23)
                check('original holder graph '+str((op,chars,allocate)),result and bytes(context)==saved and decoded(result,host)==expected)
                check('array RTTI identity '+str((op,chars,allocate)),rt.boom_runtime_type(result,C.byref(type_map),C.byref(context))==type_ptr[proof['reference_array']['id']]and bytes(context)==saved)
        reset();result,context=invoke(0,wrapped=True)
        check('null host typed NPE',not result and exception(context,'npe',''.join(f'{ord(c):04x}'for c in'host argument is null')))
        for key in('init_kind','jnu_kind','charset_kind','address_ctor_kind','concat_kind'):
            reset('UTF-16BE',b'node');host=string('node-01');variables[key].value=33
            if key=='address_ctor_kind':backing=provider([(2,v4,0)])
            if key=='concat_kind':variables['os_status'].value=11001;variables['os_error'].value=87
            result,context=invoke(host,wrapped=True)
            check('callback backend error '+key,not result and context.kind==33 and context.depth==3)
        reset();host=string('node-01');variables['jnu_opaque'].value=9;result,context=invoke(host)
        check('encoding opaque imbalance rejected',not result and context.kind==7)
        reset();backing=provider([(2,v4,0)]);host=string('node-01');variables['address_ctor_depth'].value=1;result,context=invoke(host)
        check('constructor depth imbalance rejected',not result and context.kind==7)
        reset();host=string('node-01');variables['alloc_fail'].value=1;result,context=invoke(host)
        check('native allocation failure is typed OOME',not result and exception(context,'oom'))
        reset();backing=provider([(2,v4,0)]);host=string('node-01');variables['free_fail'].value=1;result,context=invoke(host)
        check('free failure quarantines owned buffers',not result and context.kind==20 and struct.unpack_from('<Q',resources,16)[0]==1)
        before=variables['queries'].value;result,context=invoke(host)
        check('unreleased failure blocks next query without losing owner',not result and context.kind==20 and variables['queries'].value==before and struct.unpack_from('<Q',resources,16)[0]==1)
        variables['free_fail'].value=0
        check('explicit native owner retry drains all buffers',drain(C.byref(resources))==0 and struct.unpack_from('<QQ',resources,8)==(0,0))
        reset();host=string('node-01');variables['os_status'].value=11001;variables['os_error'].value=87;variables['free_fail'].value=1;result,context=invoke(host)
        check('typed exception survives cleanup failure',not result and exception(context,'unknown')and struct.unpack_from('<Q',resources,16)[0]==1)
        variables['free_fail'].value=0;assert drain(C.byref(resources))==0
        reset();backing=provider([(2,v4,0)]);host=string('parallel-node')
        def worker(index):
            context=ctx();saved=bytes(context);result,context=invoke(host,context=context,wrapped=True)
            assert result and bytes(context)==saved and decoded(result,host)==[(2,v4,0,False)]
            return result
        with concurrent.futures.ThreadPoolExecutor(max_workers=8)as executor:answers=list(executor.map(worker,range(2048)))
        parallel=len(answers);check('2048 independent concurrent managed arrays',parallel==2048 and len(set(answers))==2048)
        check('all native allocations released',variables['allocations'].value==variables['frees'].value and struct.unpack_from('<QQ',resources,8)==(0,0))
        check('lease count zero',struct.unpack_from('<I',netbuf,20)[0]==0)
    finally:
        variables['free_fail'].value=0;assert drain(C.byref(resources))==0;assert close(C.byref(netbuf))==0;assert rt.boom_heap_destroy(heap.value)==1
    receipt=dict(verified=True,cases=len(cases),case_names=cases,JNU_reference_matches=reference_matches,reference=reference_ref,
        native_parallel_queries=parallel,workers=8,real_heap_RTTI_and_exception_publication=True,Java_callback_peers_controlled=True,
        original_Java_constructors_executed=False,actual_game_entry_run=False,performance_benchmark=False,full_game_ready=False,
        commands=commands,images=[A.artifact(out/'managed.dll')],inputs=[A.artifact(__file__),machine_ref,reference_ref,runtime,implib,A.artifact(assembly),A.artifact(out/'peers.obj'),
            *[A.artifact(ROOT/'tests/fixtures'/name)for name in['inet_local_hostname_peers.asm','inet_resolver_managed_peers.asm','inet_resolver_query_peers.asm']],A.artifact(platform),*source['inputs']])
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),reference_matches=reference_matches,parallel_queries=parallel,proof=A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--machine',required=True,type=Path);parser.add_argument('--runtime',required=True,type=Path);parser.add_argument('--reference',required=True,type=Path);parser.add_argument('--output',required=True,type=Path)
    faulthandler.dump_traceback_later(300,exit=True)
    try:run(parser.parse_args())
    finally:faulthandler.cancel_dump_traceback_later()
