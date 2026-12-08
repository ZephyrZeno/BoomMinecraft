"""Real ASM heap/Class fixtures for raw attributes; these do not start Minecraft."""
import argparse
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import threading

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
B=load('rann_class_fixture',ROOT/'tests/class_protection_domain_native.py')
S=load('rann_source',ROOT/'scripts/class-raw-annotations-source.py')
U,Q,P=B.U,B.Q,B.P
check,artifact,fn=B.check,B.artifact,B.fn


def cases(runtime,dll):
    results=[]
    class Fixture(B.Fixture):
        def __init__(self):
            super().__init__(runtime,dll)
            self.raw=bytes(range(256))*3
            rows,blob,_=S.directory(16,[(i,self.raw if i==2 else b'\0\0' if i==7 else b'' if i==5 else None,{'fixture':i})for i in range(16)])
            self.arows=self.buffer(b''.join(struct.pack('<IIQ',*r)for r in rows));self.blob=self.buffer(blob)
            self.rann=self.buffer(struct.pack('<4I6Q',0x4e4e4152,1,64,16,C.addressof(self.arows),C.addressof(self.jcls),C.addressof(self.cell),C.addressof(self.blob),len(blob),16))
            self.service=fn(dll,'boom_class_raw_annotations_service',P,P,P,P,U)
        def call(self,ident=2,*,receiver=None,pool=None,ctx=None,operation=0):
            args=(Q*1)(self.mirrors[ident]if receiver is None else receiver)
            return self.service(C.byref(ctx or self.ctx),C.addressof(args),pool if pool is not None else C.addressof(self.rann),operation)
        def output(self,oop):
            check(oop and U.from_address(oop-8).value==264,'real managed byte[] kind')
            size=Q.from_address(oop-16).value;check(size<=1<<20,'fixture output length')
            return C.string_at(oop,size)
    def case(name,test):
        f=Fixture()
        try:test(f);results.append(dict(case=name,passed=True))
        finally:f.close()
    def exact(f):
        f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=117,507705,8,0x123456789abcdef0
        before=bytes(f.ctx);a=f.call();b=f.call()
        check(a!=b and f.output(a)==f.raw and f.output(b)==f.raw,'fresh exact attribute byte[]')
        C.c_ubyte.from_address(a).value=99
        check(f.output(b)==f.raw and f.output(f.call())==f.raw,'returned mutation leaked into immutable ROM')
        check(bytes(f.ctx)==before,'Context fields or opaque changed')
    case('exact_unsigned_bytes_fresh_arrays_and_immutable_source',exact)
    def empty(f):
        a=f.call(5);b=f.call(5)
        check(a and b and a!=b and f.output(a)==b'','present zero-byte attribute must be fresh nonnull array')
        check(f.output(f.call(7))==b'\0\0','present zero annotation count preserved')
    case('absent_present_empty_and_zero_annotation_count_distinct',empty)
    def absent(f):
        for i in (0,15,4,6,14,3,8):check(f.call(i)is None and f.ctx.kind==0,'qualified absence '+str(i))
    case('primitive_void_all_arrays_and_ordinary_absence',absent)
    def pending(f):
        f.ctx.pending=f.mirrors[2];before=bytes(f.ctx)
        check(f.call()is None and bytes(f.ctx)==before,'pending Throwable must preserve Context and avoid allocation')
    case('pending_Throwable_at_Context16',pending)
    def error(f):
        f.ctx.kind=20;before=bytes(f.ctx);check(f.call()is None and bytes(f.ctx)==before,'preexisting error changed')
    case('preexisting_error_preserved',error)
    for name,offset,value in [('magic',0,0),('ABI',4,2),('header_bytes',8,32),('type_capacity',12,15),('row_bytes',56,8),('reserved',60,1)]:
        def bad(f,offset=offset,value=value):
            f.put32(f.rann,offset,value);check(f.call()is None and f.ctx.kind==7,'malformed pool accepted')
        case('reject_pool_'+name,bad)
    def unknown(f):
        f.put32(f.arows,2*16,0);check(f.call()is None and f.ctx.kind==7,'unknown treated as no annotations')
    case('unqualified_type_fails_closed',unknown)
    def span(f):
        f.put64(f.arows,2*16+8,2**64-4);check(f.call()is None and f.ctx.kind==7,'overflowing blob span accepted')
    case('overflowing_attribute_span_rejected',span)
    def outside(f):
        f.put32(f.arows,2*16+4,len(f.raw)+100);check(f.call()is None and f.ctx.kind==7,'out of ROM span accepted')
    case('out_of_blob_span_rejected',outside)
    def mismatch(f):
        dummy=(Q*1)(f.heap);f.keep.append(dummy);f.put64(f.rann,32,C.addressof(dummy))
        check(f.call()is None and f.ctx.kind==7,'different heap cell accepted')
    case('actual_JCLS_heap_cell_identity_required',mismatch)
    def forged(f):
        check(f.call(receiver=f.other)is None and f.ctx.kind!=0,'non-Class receiver accepted')
    case('canonical_Class_receiver_required',forged)
    def oom(f):
        data=f.buffer(bytes(3<<20));f.put64(f.rann,40,C.addressof(data));f.put64(f.rann,48,3<<20);f.put32(f.arows,36,3<<20)
        check(f.call()is None and f.ctx.kind==3,'allocation failure must propagate OOM')
    case('managed_allocation_failure_propagated',oom)
    def concurrent(f):
        errors=[];outputs=[];lock=threading.Lock()
        def worker():
            try:
                ctx=B.B.Context()
                local=[f.call(ctx=ctx)for _ in range(16)]
                check(ctx.kind==0 and all(f.output(o)==f.raw for o in local),'concurrent bytes')
                with lock:outputs.extend(local)
            except BaseException as e:errors.append(repr(e))
        threads=[threading.Thread(target=worker)for _ in range(4)]
        for t in threads:t.start()
        for t in threads:t.join(10)
        check(not any(t.is_alive()for t in threads)and not errors and len(outputs)==len(set(outputs))==64,'concurrent fresh allocation '+str(errors))
    case('four_threads_64_distinct_arrays',concurrent)
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('output','runtime-dll','runtime-library'):p.add_argument('--'+key,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();check(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored output');out.mkdir()
    refs=[artifact(p)for p in (__file__,S.__file__,B.__file__,B.B.__file__,ROOT/'native/providers/class_raw_annotations.asm.inc',a.runtime_dll,a.runtime_library,B.TOOLS/'ml64.exe',B.TOOLS/'link.exe',B.SDK)]
    kernel=(ROOT/'native/providers/class_raw_annotations.asm.inc').read_text()
    (out/'service.asm').write_text('OPTION CASEMAP:NONE\n'+kernel+'\nEND\n')
    fixture='OPTION CASEMAP:NONE\n.data?\nALIGN 8\nPUBLIC boom_java_class_pool,boom_provider_access_pool,boom_class_protection_domain_pool,boom_heap\nboom_java_class_pool BYTE 144 DUP(?)\nboom_provider_access_pool BYTE 192 DUP(?)\nboom_class_protection_domain_pool BYTE 64 DUP(?)\nboom_heap QWORD ?\nEND\n'
    (out/'fixture.asm').write_text(fixture)
    for name in ('service','fixture'):
        r=subprocess.run([str(B.TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(out/(name+'.obj')),str(out/(name+'.asm'))],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
        (out/(name+'-ml64.log')).write_bytes(r.stdout);check(r.returncode==0,'ML64 '+name)
    dll=out/'class-raw-annotations.dll'
    r=subprocess.run([str(B.TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(dll),str(out/'service.obj'),str(out/'fixture.obj'),str(a.runtime_library),str(B.SDK),*['/EXPORT:'+n for n in ('boom_class_raw_annotations_service','boom_java_class_pool','boom_provider_access_pool','boom_class_protection_domain_pool')]],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60)
    (out/'link.log').write_bytes(r.stdout);check(r.returncode==0,'native fixture DLL LINK')
    shutil.copyfile(a.runtime_dll,out/'boom-runtime.dll')
    with os.add_dll_directory(str(out)):
        runtime=C.WinDLL(str(out/'boom-runtime.dll'));native=C.WinDLL(str(dll));result=cases(runtime,native)
    check(all(artifact(ref['path'])==ref for ref in refs),'input changed')
    proof=dict(verified=True,scope='real ASM heap/canonical Class fixtures, not original Main or whole game',case_count=len(result),cases=result,inputs=refs,inputs_before_after_equal=True,DLL=artifact(dll),full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(proof,indent=2)+'\n');print(json.dumps(dict(verified=True,cases=len(result))))
if __name__=='__main__':main()
