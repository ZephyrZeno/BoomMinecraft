"""Production Field-init object and assembly heap with controlled metadata peers.

The Field pool/UFMP rows and canonical-Class peer are fixtures, not evidence of
original game startup or game performance. Original MHF validation/object-check
helper bodies are retained verbatim in the peer DLL.
"""
from pathlib import Path
import argparse
import concurrent.futures
import ctypes as C
import importlib.util
import json
import re
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('reflective_field_native', ROOT/'scripts/method-handle-reflective-field-init-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
Q = C.c_uint64
U32 = C.c_uint32


class Context(C.Structure):
    _fields_ = [('kind',U32),('pc',U32),('uid',U32),('depth',U32),('pending',Q),('opaque',Q)]


def run(args):
    A = F.A; mr = A.artifact(args.machine); machine = json.loads(A.checked(mr).read_bytes())
    source = json.loads(A.checked(machine['source']).read_bytes()); model = json.loads(A.checked(source['model']).read_bytes())
    unit, = [u for u in machine['units'] if u['role']=='mhn-reflective-field-init']
    assembly, _ = F.render(model)
    assert unit['complete_COFF_equal'] and A.checked(unit['assembly']).read_text('utf8') == assembly
    out = args.output.resolve(); assert out.is_relative_to(ROOT/'.boom') and not out.exists(); out.mkdir(parents=True)
    runtime = A.artifact(args.runtime); implib = A.artifact(args.runtime.with_suffix('.lib'))
    (out/'boom-runtime.dll').hardlink_to(A.checked(runtime))
    field_cid = model['core_classes']['java/lang/reflect/Field']['class_id']; member_cid = model['core_classes']['java/lang/invoke/MemberName']['class_id']
    layout = model['Field_layout']['candidate']; ml = model['MemberName_layout']['candidate']
    data = ('option casemap:none\nEXTERN boom_heap_contains:PROC\nEXTERN boom_object_check:PROC\n.data\nALIGN 8\n'
            'PUBLIC boom_heap_ptr\nboom_heap_ptr QWORD 0\n')
    for name, size in [('boom_mhn_field_pool',256),('boom_normal_field_pool',192),('test_ufmp',128),('test_jcls',144),('test_rtyp',48),('test_dummy',32)]:
        data += f'PUBLIC {name}\n{name} BYTE {size} DUP(0)\n'
    for name, shape in [('boom_layout'+str(field_cid),layout),('test_member_layout',ml),('test_class_layout',dict(payload_bytes=8,reference_prefix=0,fields=[{}]))]:
        data += f"PUBLIC {name}\n{name} DWORD 04F424A43h,2\n QWORD {shape['payload_bytes']}\n DWORD {shape['reference_prefix']},{len(shape['fields'])}\n"
    variables = ['old_calls','old_context','old_argv','old_kind','id_kind','id_pending']
    for name in variables:data += 'PUBLIC test_'+name+'\ntest_'+name+' QWORD 0\n'
    peer_source = ROOT/'native/providers/method_handle_field_resolve.asm.inc'; peer = peer_source.read_text('utf8')
    for name in ('mhf_pool_valid','mhf_check_object'):
        match, = list(re.finditer(r'(?m)^'+name+r' PROC[^\n]*\n[\s\S]*?^'+name+r' ENDP\n',peer))
        data += '.code\nPUBLIC '+name+'\n'+match[0]+'\n'
    data += '''
.code
PUBLIC boom_mhn_reflective_init_external
boom_mhn_reflective_init_external PROC
 lock inc QWORD PTR [test_old_calls]
 mov QWORD PTR [test_old_context],rcx
 mov QWORD PTR [test_old_argv],rdx
 mov eax,DWORD PTR [test_old_kind]
 test eax,eax
 jz test_old_done
 test rcx,rcx
 jz test_old_done
 mov DWORD PTR [rcx],eax
test_old_done:
 xor eax,eax
 ret
boom_mhn_reflective_init_external ENDP
PUBLIC boom_java_class_typeid
boom_java_class_typeid PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 sub rsp,40
 .allocstack 40
 .endprolog
 mov rbx,rcx
 mov rsi,r8
 mov eax,DWORD PTR [test_id_kind]
 mov r10,QWORD PTR [test_id_pending]
 test eax,eax
 jnz test_id_fault
 test r10,r10
 jnz test_id_fault
 test rsi,rsi
 jz test_id_bad
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov rdx,rsi
 call boom_heap_contains
 test eax,eax
 jz test_id_bad
 mov eax,DWORD PTR [rsi]
 jmp test_id_done
test_id_fault:
 mov DWORD PTR [rbx],eax
 mov QWORD PTR [rbx+16],r10
 jmp test_id_failure
test_id_bad:
 mov DWORD PTR [rbx],7
test_id_failure:
 mov eax,-1
test_id_done:
 add rsp,40
 pop rsi
 pop rbx
 ret
boom_java_class_typeid ENDP
END
'''
    peers = out/'peers.asm'; peers.write_text(data,'utf8',newline='\n')
    exports = unit['exports']+['boom_heap_ptr','boom_mhn_field_pool','boom_normal_field_pool','test_ufmp','test_jcls','test_rtyp','test_dummy','boom_layout'+str(field_cid),'test_member_layout','test_class_layout']+['test_'+n for n in variables]
    tool = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64'); commands = []
    for stage, argv in [('assemble',[str(tool/'ml64.exe'),'/nologo','/c','/Fo'+str(out/'peers.obj'),str(peers)]),
                        ('link',[str(tool/'link.exe'),'/nologo','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64','/OUT:'+str(out/'field-init.dll'),str(out/'peers.obj'),str(A.checked(unit['object'])),str(A.checked(implib))]+['/EXPORT:'+n for n in exports])]:
        with(out/(stage+'.log')).open('xb')as log:r = subprocess.run(argv,stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=90)
        assert r.returncode==0,stage; commands.append(dict(stage=stage,argv=argv,exit_code=0,CreateNoWindow=True))
    rt = C.WinDLL(str(out/'boom-runtime.dll')); dll = C.WinDLL(str(out/'field-init.dll'))
    rt.boom_heap_create.argtypes, rt.boom_heap_create.restype = [Q], C.c_void_p
    rt.boom_heap_destroy.argtypes, rt.boom_heap_destroy.restype = [C.c_void_p], U32
    rt.boom_object_new.argtypes, rt.boom_object_new.restype = [C.c_void_p,C.c_void_p,C.c_void_p], C.c_void_p
    heap = Q.in_dll(dll,'boom_heap_ptr'); heap.value = rt.boom_heap_create(32*1024*1024); assert heap.value
    globals_ = {n:Q.in_dll(dll,'test_'+n) for n in variables}
    def address(n,size):return C.addressof((C.c_ubyte*size).in_dll(dll,n))
    def w32(p,n,v):U32.from_address(p+n).value=v
    def w64(p,n,v):Q.from_address(p+n).value=v
    def r32(p,n=0):return U32.from_address(p+n).value
    def r64(p,n=0):return Q.from_address(p+n).value
    def heap_stats():return tuple(r64(heap.value,n)for n in(48,56,64))
    fi=address(F.POOL,128); original_fi=C.string_at(fi,128)
    mhf=address('boom_mhn_field_pool',256); normal=address('boom_normal_field_pool',192); ufmp=address('test_ufmp',128); jcls=address('test_jcls',144); rtyp=address('test_rtyp',48); dummy=address('test_dummy',32)
    fl=address('boom_layout'+str(field_cid),24); mlp=address('test_member_layout',24); cl=address('test_class_layout',24)
    capacity=116146; prefix=109945; field_ranges=C.create_string_buffer(capacity*8); reflection_ranges=C.create_string_buffer(prefix*16); rows=C.create_string_buffer(3*96); page=C.create_string_buffer(65536); pages=(Q*1)(C.addressof(page))
    for p,magic,abi in [(jcls,0x4a434c53,1),(rtyp,0x52545950,2),(ufmp,0x55464d50,2),(mhf,0x5246484d,1),(normal,0x4e464c44,1)]:w32(p,0,magic);w32(p,4,abi)
    w32(jcls,12,capacity);w64(jcls,48,C.addressof(heap));w32(rtyp,12,capacity)
    w32(ufmp,8,capacity);w32(ufmp,12,8);w32(ufmp,88,1);w32(ufmp,92,1);w32(ufmp,108,64);w64(ufmp,112,0x55464c3200000000)
    for off in range(16,88,8):w64(ufmp,off,dummy)
    w64(ufmp,16,C.addressof(heap));w64(ufmp,24,jcls);w64(ufmp,32,rtyp);w64(ufmp,72,C.addressof(field_ranges));w64(ufmp,80,C.addressof(pages))
    w32(mhf,8,256);w32(mhf,12,prefix)
    for off in range(16,160,8):w64(mhf,off,dummy)
    for off,value in [(16,C.addressof(heap)),(24,rtyp),(32,jcls),(40,ufmp),(64,mlp)]:w64(mhf,off,value)
    mn=model['fields']['java/lang/invoke/MemberName']; ff=model['fields']['java/lang/reflect/Field']
    for off,key in [(192,'clazz'),(204,'method'),(212,'flags')]:w32(mhf,off,mn[key]['offset'])
    w32(normal,8,prefix);w32(normal,12,3);w64(normal,16,jcls);w64(normal,24,C.addressof(heap));w64(normal,32,C.addressof(reflection_ranges));w64(normal,40,C.addressof(rows));w64(normal,48,fl);w32(normal,120,96);w32(normal,124,16)
    holder=42; w32(C.addressof(field_ranges),holder*8,1);w32(C.addressof(field_ranges),holder*8+4,3)
    C.memmove(C.addressof(reflection_ranges)+holder*16,struct.pack('<4I',0,3,1,0),16)
    specs=[(2,4680,False,9,8,1),(0x19,4680,True,9,8,3),(0x12,4,True,5,4,0)]
    for slot,(access,typ,trusted,kind,width,flags)in enumerate(specs):
        p=C.addressof(rows)+slot*96
        for off,value in [(0,holder),(4,slot),(8,access),(12,typ),(80,int(trusted)),(84,slot+1)]:w32(p,off,value)
        u=C.addressof(page)+(slot+1)*64
        for off,value in [(0,holder),(4,slot),(8,access),(12,kind),(20,1),(24,width),(28,flags),(48,slot+1)]:w32(u,off,value)
        w64(u,32,0 if access&8 else 1)
    service=getattr(dll,F.SERVICE);service.argtypes,service.restype=[C.c_void_p,C.c_void_p,C.c_void_p],Q
    route=getattr(dll,F.ROUTE);route.argtypes,route.restype=[C.c_void_p,C.c_void_p],Q
    cases=[]
    def check(n,v):assert v,n;cases.append(n)
    def context():return Context(0,7001,7002,3,0,0x12345678)
    def new(layout):
        c=context();p=rt.boom_object_new(heap.value,layout,C.byref(c));assert p and c.kind==0;return p
    def mirror(i):p=new(cl);w32(p,0,i);return p
    holder_mirror=mirror(holder); type_mirrors={4680:mirror(4680),4:mirror(4)}
    def field(slot=0):
        p=new(fl);access,typ,trusted,*_=specs[slot]
        for key,value in [('clazz',holder_mirror),('type',type_mirrors[typ])]:w64(p,ff[key]['offset'],value)
        w32(p,ff['slot']['offset'],slot);w32(p,ff['modifiers']['offset'],access);C.c_ubyte.from_address(p+ff['trustedFinal']['offset']).value=int(trusted);return p
    def member():
        p=new(mlp);C.memset(p,0x5a,ml['payload_bytes']);return p
    def invoke(f,m=None,c=None,wrapped=False,binding=None):
        m=m or member();c=c or context();argv=(Q*2)(m,f)
        result=route(C.byref(c),argv)if wrapped else service(C.byref(c),argv,binding or fi)
        return result,c,m
    fields=[field(i)for i in range(3)]
    try:
        for slot,f in enumerate(fields):
            m=member();before=C.string_at(m,ml['payload_bytes']);c=context();old=bytes(c);used=heap_stats();result,c,_=invoke(f,m,c,wrapped=True)
            expected=bytearray(before);struct.pack_into('<Q',expected,mn['clazz']['offset'],holder_mirror);struct.pack_into('<Q',expected,mn['method']['offset'],0)
            access,_,trusted,*_=specs[slot];flags=access|0x40000|((2 if access&8 else 1)<<24)|(0x200000 if trusted else 0);struct.pack_into('<I',expected,mn['flags']['offset'],flags)
            check('exact metadata only '+str(slot),result==0 and bytes(c)==old and C.string_at(m,len(expected))==bytes(expected)and heap_stats()==used)
        for key,value in [('kind',19),('pending',0xbeef)]:
            c=context();setattr(c,key,value);old=bytes(c);m=member();before=C.string_at(m,ml['payload_bytes']);invoke(fields[0],m,c,wrapped=True)
            check('incoming '+key,bytes(c)==old and C.string_at(m,len(before))==before)
        for target in [0,holder_mirror,1]:
            c=context();argv=(Q*2)(member(),target);old=globals_['old_calls'].value;route(C.byref(c),argv)
            check('old callback '+str(target),globals_['old_calls'].value==old+1 and globals_['old_context'].value==C.addressof(c)and globals_['old_argv'].value==C.addressof(argv))
        c=context();argv=(Q*2)(0,fields[0]);old=globals_['old_calls'].value;route(C.byref(c),argv);check('null mname delegates',globals_['old_calls'].value==old+1)
        for key,value in [('id_kind',23),('id_pending',0xcafe)]:
            globals_[key].value=value;c=context();m=member();before=C.string_at(m,ml['payload_bytes']);invoke(fields[0],m,c)
            check('Class identity failure '+key,(c.kind,c.pending)==((value,0)if key=='id_kind'else(0,value))and C.string_at(m,len(before))==before);globals_[key].value=0
        def bad(name,change,restore,expected=7,f=None):
            m=member();before=C.string_at(m,ml['payload_bytes']);change();_,c,_=invoke(f or fields[0],m)
            check(name,c.kind==expected and c.pending==0 and C.string_at(m,len(before))==before);restore()
        for key,width,value in [('slot',4,99),('modifiers',4,1),('trustedFinal',1,2),('clazz',8,0),('type',8,holder_mirror)]:
            p=fields[0]+ff[key]['offset'];old=C.string_at(p,width)
            bad('Field '+key,lambda p=p,w=width,v=value:C.memmove(p,v.to_bytes(w,'little'),w),lambda p=p,b=old:C.memmove(p,b,len(b)))
        for offset,value,expected in [(0,43,7),(4,1,7),(8,1,7),(12,4,7),(28,1,20),(80,2,7),(84,8,7),(88,1,7)]:
            p=C.addressof(rows)+offset;old=r32(p)
            bad('Row96 '+str(offset),lambda p=p,v=value:w32(p,0,v),lambda p=p,v=old:w32(p,0,v),expected)
        for offset,value in [(0,43),(4,1),(12,0),(20,0),(24,4),(28,0),(40,1),(48,7),(52,1),(56,1)]:
            p=C.addressof(page)+64+offset;old=r32(p)
            bad('Field64 '+str(offset),lambda p=p,v=value:w32(p,0,v),lambda p=p,v=old:w32(p,0,v))
        range_address=C.addressof(reflection_ranges)+holder*16
        for offset,value,expected in [(0,0xffffffff,7),(4,0xffffffff,7),(8,3,20),(12,1,7)]:
            old=r32(range_address,offset);bad('Range16 '+str(offset),lambda o=offset,v=value:w32(range_address,o,v),lambda o=offset,v=old:w32(range_address,o,v),expected)
        kernel=C.WinDLL('kernel32',use_last_error=True);kernel.VirtualProtect.argtypes=[C.c_void_p,C.c_size_t,U32,C.POINTER(U32)];kernel.VirtualProtect.restype=U32
        previous=U32();assert kernel.VirtualProtect(fi,128,4,C.byref(previous))
        try:
            for offset,width,value in [(0,4,0),(4,4,2),(8,4,96),(12,4,1),(16,8,0),(24,8,0),(32,8,0),(40,8,1),(64,4,0),(68,4,1),(72,4,0),(80,4,0),(84,4,0),(88,4,0),(92,4,1),(96,4,8),(104,4,0),(108,4,0),(112,4,0),(120,8,1)]:
                C.memmove(fi,original_fi,128);p=fi+offset
                bad('ROM '+str(offset),lambda p=p,w=width,v=value:C.memmove(p,v.to_bytes(w,'little'),w),lambda:C.memmove(fi,original_fi,128))
        finally:
            C.memmove(fi,original_fi,128);scratch=U32();assert kernel.VirtualProtect(fi,128,previous.value,C.byref(scratch))
        # All members exist before queries: the service itself allocates nothing.
        before_members=heap_stats();members=[member()for _ in range(1024)];used=heap_stats()
        check('allocation counters observe fixture setup',used[0]>before_members[0]and used[1]==before_members[1]+1024)
        def worker(m):
            _,c,_=invoke(fields[0],m);assert c.kind==c.pending==0 and r64(m,mn['clazz']['offset'])==holder_mirror;return r32(m,mn['flags']['offset'])
        with concurrent.futures.ThreadPoolExecutor(max_workers=8)as workers:values=list(workers.map(worker,members))
        check('8-thread no-allocation queries',len(values)==1024 and set(values)=={0x01040002}and heap_stats()==used)
    finally:assert rt.boom_heap_destroy(heap.value)==1;heap.value=0
    inputs=[mr,machine['source'],source['model'],unit['assembly'],unit['object'],unit['canonical_assembly'],unit['canonical_object'],runtime,implib,A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.KERNEL),A.artifact(F.U),A.artifact(peer_source),A.artifact(peers)]
    for ref in inputs:A.checked(ref)
    value=dict(verified=True,cases=len(cases),case_names=cases,commands=commands,DLL=A.artifact(out/'field-init.dll'),actual_assembly_heap_used=True,original_MHF_helper_bodies_used=True,Class_identity_and_catalogue_rows_are_controlled=True,no_allocation_during_successful_queries=True,concurrent_queries=1024,workers=8,game_performance_validated=False,full_game_ready=False,inputs=inputs)
    (out/'verification.json').write_text(json.dumps(value,indent=2)+'\n','utf8');print(json.dumps(dict(verified=True,cases=len(cases),receipt=A.artifact(out/'verification.json'))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--machine',type=Path,required=True);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);run(p.parse_args())
