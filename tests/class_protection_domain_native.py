"""Small original-runtime Class reverse-index/PD-read fixtures; not whole Java."""
import argparse
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zipfile

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.lib')
U,Q,P=C.c_uint32,C.c_uint64,C.c_void_p


def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m


B=load('cpd_fixture_primitives',ROOT/'tests/normal_protection_domains_native.py')
S=load('cpd_source',ROOT/'scripts/class-protection-domain-source.py')
F=load('cpd_original_frames',ROOT/'scripts/verify-batch-frames.py')
O=load('cpd_complete_COFF',ROOT/'scripts/jimage-owner-candidate.py')
check,artifact,fn=B.check,B.artifact,B.function


def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as f:
        if isinstance(value,str):f.write(value)
        else:json.dump(value,f,indent=2);f.write('\n')


class Fixture:
    def __init__(self,rt,dll):
        self.rt,self.dll,self.keep=rt,dll,[];self.ctx=B.Context()
        self.heap=fn(rt,'boom_heap_create',P,Q)(2<<20);check(self.heap,'actual heap')
        self.cell=(Q*1)(self.heap);self.keep.append(self.cell)
        self.types=[self.buffer(bytes(40))for _ in range(16)]
        for i,t in enumerate(self.types):
            kind=0 if i in (0,15) else 3 if i in (4,6,14) else 2 if i==7 else 1
            component={4:10,6:0,14:4}.get(i)
            C.memmove(C.addressof(t),struct.pack('<4I2Q2I',0x54595045,1,kind,0,C.addressof(self.types[component])if component is not None else 0,0,0,0),40)
        self.class_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,24,3,3))
        self.pd_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,8,0,1))
        self.other_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,8,0,1))
        rows=b''.join(struct.pack('<QQIIQII',C.addressof(layout),C.addressof(self.types[i]),i,0,size,0,0)
                      for layout,i,size in [(self.pd_layout,12,8),(self.other_layout,13,8),(self.class_layout,1,24)])
        self.rrows=self.buffer(rows);self.rmap=self.buffer(struct.pack('<4I2Q',0x52545950,1,3,16,C.addressof(self.rrows),0))
        new=fn(rt,'boom_object_new',P,P,P,P)
        self.pd=[new(self.heap,C.addressof(self.pd_layout),C.byref(self.ctx))for _ in range(2)]
        self.other=new(self.heap,C.addressof(self.other_layout),C.byref(self.ctx))
        self.class_roots=(Q*16)();self.reverse=(Q*64)();self.loader=(Q*1)();self.modules=(Q*1)();self.module_loaders=(U*1)()
        self.records=self.buffer(b''.join(struct.pack('<Q8IQ',C.addressof(t),{4:10,6:0,14:4}.get(i,0xffffffff),0xffffffff,0,0,1,1,65,0,0)for i,t in enumerate(self.types)))
        self.jcls=(C.c_ubyte*144).in_dll(dll,'boom_java_class_pool');C.memset(C.addressof(self.jcls),0,144)
        for off,val in [(0,0x4a434c53),(4,1),(12,16),(80,31),(84,1),(88,1),(92,1),(96,0),(100,8),(104,16),(108,1)]:self.put32(self.jcls,off,val)
        for off,val in [(16,C.addressof(self.class_roots)),(24,C.addressof(self.records)),(32,C.addressof(self.class_layout)),(40,C.addressof(self.rmap)),
                        (48,C.addressof(self.cell)),(56,C.addressof(self.loader)),(64,C.addressof(self.modules)),(72,C.addressof(self.reverse)),
                        (112,C.addressof(self.types[8])),(120,C.addressof(self.types[9])),(128,C.addressof(self.module_loaders))]:self.put64(self.jcls,off,val)
        self.mirrors=[]
        for i in range(16):
            m=fn(rt,'boom_java_class_load',P,P,P,U)(C.byref(self.ctx),C.addressof(self.jcls),i)
            check(m and self.ctx.kind==0,'real canonical Class load '+str(i));self.mirrors.append(m)
        self.bound=(U*16)();self.domain_roots=(Q*16)();self.aliases=(U*16)(*range(16));self.aliases[3]=2
        self.bound[2]=self.bound[5]=self.bound[7]=1;self.domain_roots[2]=self.pd[0];self.domain_roots[7]=self.pd[1]
        self.access=(C.c_ubyte*192).in_dll(dll,'boom_provider_access_pool');C.memset(C.addressof(self.access),0,192)
        dummy=self.buffer(bytes(64));trace=self.buffer(bytes(48))
        for off,val in [(0,0x50434341),(4,3),(8,4),(116,16),(144,16)]:self.put32(self.access,off,val)
        for off in range(16,96,8):self.put64(self.access,off,C.addressof(dummy))
        for off,val in [(16,C.addressof(self.cell)),(24,C.addressof(self.rmap)),(32,C.addressof(self.jcls)),(40,C.addressof(trace)),
                        (88,C.addressof(self.types[12])),(120,C.addressof(self.domain_roots)),(128,C.addressof(self.bound)),(136,C.addressof(dummy)),
                        (152,C.addressof(self.types[8])),(168,C.addressof(self.aliases))]:self.put64(self.access,off,val)
        self.pool_addr=C.addressof((Q*8).in_dll(dll,'boom_class_protection_domain_pool'))

    def buffer(self,b):
        v=C.create_string_buffer(b,len(b));self.keep.append(v);return v
    @staticmethod
    def put32(obj,off,val):U.from_address(C.addressof(obj)+off).value=val
    @staticmethod
    def put64(obj,off,val):Q.from_address(C.addressof(obj)+off).value=val
    def call(self,ident=None,*,receiver=None,pool=None,operation=0,ctx=None):
        if receiver is None:receiver=self.mirrors[ident]
        args=(Q*1)(receiver)
        return fn(self.dll,'boom_class_protection_domain_service',P,P,P,P,U)(C.byref(ctx or self.ctx),C.addressof(args),pool or self.pool_addr,operation)
    def close(self):check(fn(self.rt,'boom_heap_destroy',U,P)(self.heap)==1,'real heap cleanup')


def cases(rt,dll):
    results=[]
    def case(name,verify):
        f=Fixture(rt,dll)
        try:extra=verify(f)or{};results.append(dict(case=name,passed=True,**extra))
        finally:f.close()
    def classes(f):
        f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=123,321,4,0x123456789abcdef0;before=bytes(f.ctx)
        check(f.call(2)==f.pd[0] and f.call(3)==f.pd[0] and f.call(7)==f.pd[1],'ordinary/interface/alias PD identity')
        check(f.call(5) is None and bytes(f.ctx)==before,'trusted bootstrap null/Context preservation')
        check(f.bound[3]==0 and f.domain_roots[3]==0,'redundant generated target publication occurred')
        return dict(canonical_Class_mirrors_created_by_real_runtime=True,Context32_preserved=True)
    case('ordinary_interface_generated_host_alias_and_trusted_bootstrap_identity',classes)
    def null_kinds(f):
        for i in (0,15,4,6,14):check(f.call(i)is None and f.ctx.kind==0,'primitive/void/array raw null '+str(i))
        check(f.bound[10]==0,'unbound array component unexpectedly bound')
    case('primitive_void_reference_primitive_multiarrays_NULL_even_unbound_component',null_kinds)
    def unbound(f):
        check(f.call(10)is None and f.ctx.kind==7 and not f.bound[10],'unbound ordinary became Java fallback null')
        check(Q.from_address(C.addressof(f.access)+160).value==0,'read lock leaked')
    case('unbound_ordinary_domain_explicit_builtin7',unbound)
    def pending(f):
        f.ctx.kind,f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.pending,f.ctx.opaque=32,7,11,17,f.pd[0],0x8877665544332211
        before=bytes(f.ctx);check(f.call(2)is None and bytes(f.ctx)==before,'pending all4Q changed')
    case('pending32_all_four_QWORDs_preserved',pending)
    for name,alter in [('alias_oob',lambda f:f.aliases.__setitem__(3,16)),('alias_chain',lambda f:f.aliases.__setitem__(2,5)),
                       ('bound_state2',lambda f:f.bound.__setitem__(2,2)),('noncanonical_Class_root',lambda f:f.class_roots.__setitem__(3,f.mirrors[5])),
                       ('capacity_mismatch',lambda f:f.put32(f.access,116,15)),('Access_ABI2',lambda f:f.put32(f.access,4,2))]:
        def reject(f,alter=alter):
            alter(f);before=bytes(f.domain_roots),bytes(f.bound)
            check(f.call(3)is None and f.ctx.kind==7 and before==(bytes(f.domain_roots),bytes(f.bound)),'invalid metadata accepted')
            check(Q.from_address(C.addressof(f.access)+160).value==0,'invalid path leaked lock')
        case(name+'_reject',reject)
    def fake(f):
        fake=fn(f.rt,'boom_object_new',P,P,P,P)(f.heap,C.addressof(f.class_layout),C.byref(f.ctx))
        check(f.call(receiver=fake)is None and f.ctx.kind==7,'Class-shaped noncanonical heap object accepted')
    case('real_Class_layout_object_not_in_reverse_index_rejected',fake)
    def wrong(f):check(f.call(receiver=f.pd[0])is None and f.ctx.kind==7,'wrong receiver layout accepted')
    case('wrong_heap_object_layout_rejected',wrong)
    def null_receiver(f):check(f.call(receiver=0)is None and f.ctx.kind==4,'null Class receiver did not use real typeid guard')
    case('null_Class_real_runtime_typeid_builtin4',null_receiver)
    def invalid_op(f):check(f.call(2,operation=1)is None and f.ctx.kind==7,'wrong operation accepted')
    case('unsupported_operation_rejected',invalid_op)
    def lock(f):
        held,done,details=threading.Event(),threading.Event(),{}
        def writer():
            fn(dll,'fixture_writer_enter',None,P)(C.addressof(f.access));held.set()
            try:
                time.sleep(.08);check(not done.is_set(),'getter passed held original writer lock');details['blocked']=True
            finally:fn(dll,'fixture_writer_exit',None,P)(C.addressof(f.access))
        t=threading.Thread(target=writer);t.start();check(held.wait(3),'writer not held')
        value=f.call(2);done.set();t.join(3)
        check(not t.is_alive() and details.get('blocked') and value==f.pd[0] and f.ctx.kind==0,'shared reader/writer ordering')
        check(Q.from_address(C.addressof(f.access)+160).value==0,'post-lock state')
    case('actual_Access_shared_read_waits_for_existing_writer',lock)
    def parallel(f):
        barrier=threading.Barrier(4);values=[]
        def query():
            ctx=B.Context();barrier.wait();observed=[f.call(3,ctx=ctx)for _ in range(16)];values.append((ctx.kind,observed))
        threads=[threading.Thread(target=query)for _ in range(4)]
        for t in threads:t.start()
        for t in threads:t.join(5)
        check(all(not t.is_alive()for t in threads)and len(values)==4 and all(k==0 and a==[f.pd[0]]*16 for k,a in values),'four real OS query results')
    case('four_OS_threads_same_canonical_domain_identity',parallel)
    def noalloc(f):
        header=C.string_at(f.heap,128);roots=bytes(f.domain_roots);jroots=bytes(f.class_roots)
        for _ in range(20):check(f.call(2)==f.pd[0]and f.call(4)is None,'repeat result')
        check(C.string_at(f.heap,128)==header and roots==bytes(f.domain_roots)and jroots==bytes(f.class_roots),'query allocated or changed heap/roots')
    case('warmed_query_zero_allocation_heap_header_and_root_banks_exact',noalloc)
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('output','access-assembly','runtime-library','runtime-dll','classes-index','java-base-jmod'):p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--access-sha256',required=True);args=p.parse_args();out=args.output.resolve()
    check(out!=ROOT/'.boom'and out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored project output');out.mkdir()
    refs=[artifact(x)for x in [__file__,S.__file__,ROOT/'native/providers/class_protection_domain.asm.inc',args.access_assembly,F.__file__,O.__file__,B.__file__,args.runtime_library,args.runtime_dll,TOOLS/'ml64.exe',TOOLS/'link.exe',SDK,args.classes_index,args.java_base_jmod]]
    check(refs[3]['digest']['sha256']==args.access_sha256,'actual Access source hash')
    save(out/'inputs-before.json',refs);save(out/'owned-job.json',dict(pid=os.getpid(),scope='small native query fixture'))
    start=time.monotonic()
    try:
        classes=args.classes_index
        with classes.open()as stream:
            for line in stream:
                row=json.loads(line)
                if row['name']=='java/lang/Class'and row['origin']['loader']=='bootstrap':break
            else:raise ValueError('original Class absent')
        with zipfile.ZipFile(args.java_base_jmod)as z:raw=z.read('classes/java/lang/Class.class')
        native=S.project(row,raw,F.original_methods);save(out/'original-native.json',native)
        (out/'original-Class.class').write_bytes(raw)
        access=args.access_assembly.read_text(encoding='utf-8')
        sources,model=S.render(native,access,(ROOT/'native/providers/class_protection_domain.asm.inc').read_text(),F.native_adapter)
        save(out/'source-model.json',model)
        def assemble(text,path):
            source,obj=path.with_suffix('.asm'),path.with_suffix('.obj');save(source,text)
            r=subprocess.run([str(TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),str(source)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
            path.with_suffix('.log').write_bytes(r.stdout);check(r.returncode==0,'ML64 '+path.name);return source,obj
        units=[]
        for role,text in sources.items():
            d=out/role;d.mkdir();a=assemble(text,d/'actual');b=assemble(text,d/'canonical');an,bn=O.normalized_coff(a[1]),O.normalized_coff(b[1]);check(an==bn,'complete canonical O')
            units.append(dict(role=role,assembly=artifact(a[0]),object=artifact(a[1]),canonical_assembly=artifact(b[0]),canonical_object=artifact(b[1]),exports=an['exports'],imports=an['imports']))
        fixture='OPTION CASEMAP:NONE\n.data?\nALIGN 8\nPUBLIC boom_java_class_pool\nboom_java_class_pool BYTE 144 DUP(?)\nPUBLIC boom_provider_access_pool\nboom_provider_access_pool BYTE 192 DUP(?)\n.code\n'
        for name in ('nac_acquire_exclusive','nac_release_exclusive'):
            m=re.search(r'(?m)^'+name+r' PROC[^\n]*\n',access);end=access.index(name+' ENDP',m.end())+len(name+' ENDP')
            old=access[m.start():end];renamed=re.sub(r'\bnac_','fcp_',old);check(re.sub(r'\bfcp_','nac_',renamed)==old,'fixture lock exact source inverse');fixture+=renamed+'\n'
        fixture+='PUBLIC fixture_writer_enter\nfixture_writer_enter PROC FRAME\n sub rsp,40\n .allocstack 40\n .endprolog\n add rcx,160\n call fcp_acquire_exclusive\n add rsp,40\n ret\nfixture_writer_enter ENDP\nPUBLIC fixture_writer_exit\nfixture_writer_exit PROC\n add rcx,160\n jmp fcp_release_exclusive\nfixture_writer_exit ENDP\nEND\n'
        fixture_unit=assemble(fixture,out/'fixture')
        service=next(u for u in units if u['role']=='class-protection-domain-service');dll=out/'class-protection-domain.dll'
        exports=service['exports']+['boom_java_class_pool','boom_provider_access_pool','fixture_writer_enter','fixture_writer_exit']
        cmd=[str(TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(dll),service['object']['path'],str(fixture_unit[1]),str(args.runtime_library),str(SDK),*['/EXPORT:'+n for n in exports]]
        r=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW);(out/'link.log').write_bytes(r.stdout);check(r.returncode==0,'small native query DLL LINK')
        shutil.copyfile(args.runtime_dll,out/'boom-runtime.dll')
        print(json.dumps(dict(stage='two complete pairs+small service DLL LINK0; actual Class mirror tests',pid=os.getpid())),flush=True)
        with os.add_dll_directory(str(out)):
            runtime=C.WinDLL(str(out/'boom-runtime.dll'));dll_native=C.WinDLL(str(dll));result=cases(runtime,dll_native)
        save(out/'cases.json',result);check(all(artifact(r['path'])==r for r in refs),'input changed')
        proof=dict(verified=True,scope='native Class typeid/reverse/canonical mirror and Access PD query fixtures, not original Class public Java wrapper or whole VM',
            units=units,complete_COFF_equal=True,actual_canonical_source_byte_equal=True,source_model=artifact(out/'source-model.json'),
            original_native=artifact(out/'original-native.json'),original_Class=artifact(out/'original-Class.class'),
            DLL=artifact(dll),cases=artifact(out/'cases.json'),case_count=len(result),all_fixture_heaps_closed=True,
            actual_runtime_Class_load_and_typeid=True,Class_mirror_PD_field_synchronization=False,original_Java_PD_constructors_or_public_Class_wrapper_executed=False,
            new_roots_or_whole_LINK_VM_SourceV=False,inputs_before_after_equal=True,inputs=refs,elapsed_seconds=time.monotonic()-start)
        save(out/'verification.json',proof);print(json.dumps(dict(verified=True,case_count=len(result),verification=artifact(out/'verification.json'))),flush=True)
    except BaseException as e:
        save(out/'first-failure.json',dict(error=repr(e),elapsed_seconds=time.monotonic()-start));raise


if __name__=='__main__':main()
