"""Real ASM canonical Class/typed array fixtures, not a Minecraft startup test."""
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
B=load('cifc_fixture',ROOT/'tests/class_protection_domain_native.py');S=load('cifc_source',ROOT/'scripts/class-permitted-subclasses-source.py');U,Q,P=B.U,B.Q,B.P;check,artifact,fn=B.check,B.artifact,B.fn
def cases(runtime,dll):
    results=[]
    class Fixture(B.Fixture):
        def __init__(self):
            super().__init__(runtime,dll)
            # Explicit synthetic metadata: three interfaces and canonical Class[].
            for ident in (2,3):self.put32(self.types[ident],8,2)
            self.put64(self.types[4],16,C.addressof(self.types[1]));self.put32(self.records,4*48+8,1)
            Q.from_address(self.mirrors[4]+16).value=self.mirrors[1]
            rows,ids,_=S.directory(16,[(i,0 if i==13 else 2 if i in(5,7,9)else 1,[3,2]if i==5 else[8]if i==7 else[]if i==9 else None,{'unavailable_reason':'fixture unsupported'}if i==13 else{'fixture':i})for i in range(16)])
            self.irows=self.buffer(b''.join(struct.pack('<IIQ',*row)for row in rows));self.ids=(U*len(ids))(*ids);self.keep.append(self.ids)
            self.pool=self.buffer(struct.pack('<4I5Q4IQ',0x43535043,1,80,16,C.addressof(self.irows),C.addressof(self.jcls),C.addressof(self.cell),C.addressof(self.types[4]),C.addressof(self.ids),len(ids),16,4,0,0))
            self.service=fn(dll,'boom_class_permitted_subclasses_service',P,P,P,P,U)
        def call(self,ident=5,*,receiver=None,pool=None,ctx=None,operation=0):
            args=(Q*1)(self.mirrors[ident]if receiver is None else receiver)
            return self.service(C.byref(ctx or self.ctx),C.addressof(args),pool if pool is not None else C.addressof(self.pool),operation)
        def output(self,oop):
            check(oop and Q.from_address(oop-8).value==C.addressof(self.types[4]),'canonical typed Class[] header')
            refs=U.from_address(oop-20).value;check(Q.from_address(oop-16).value==refs*8 and refs<=65535,'reference prefix and payload')
            return list((Q*refs).from_address(oop))
    def case(name,test):
        f=Fixture()
        try:test(f);results.append(dict(case=name,passed=True))
        finally:f.close()
    def direct(f):
        f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=15,41433,45,0x123456789abcdef0;before=bytes(f.ctx)
        a,b=f.call(),f.call();check(a!=b and f.output(a)==f.output(b)==[f.mirrors[3],f.mirrors[2]],'direct order or fresh arrays')
        Q.from_address(a).value=0;check(f.output(b)==f.output(f.call())==[f.mirrors[3],f.mirrors[2]],'mutable returned array leaked')
        check(bytes(f.ctx)==before,'Context or opaque metadata changed')
    case('raw_native_CP_order_fresh_canonical_Class_arrays',direct)
    case('raw_native_allows_resolved_ordinary_class',lambda f:check(f.output(f.call(7))==[f.mirrors[8]],'ordinary class candidate rejected'))
    def empty(f):
        a,b=f.call(9),f.call(9);check(a and b and a!=b and f.output(a)==f.output(b)==[],'present empty must allocate independent nonnull arrays')
    case('present_empty_sealed_attribute_fresh_arrays',empty)
    def absent(f):
        before=bytes(f.ctx)
        for i in(0,15,4,6,14,1):check(f.call(i)is None and bytes(f.ctx)==before,'absent must return NULL')
    case('absent_attribute_is_NULL_including_safe_primitive_array_extension',absent)
    def pending(f):
        f.ctx.pending=f.mirrors[2];before=bytes(f.ctx);check(f.call()is None and bytes(f.ctx)==before,'pending Throwable changed')
    case('pending_Throwable_at_Context16_preserved',pending)
    def error(f):
        f.ctx.kind=20;before=bytes(f.ctx);check(f.call()is None and bytes(f.ctx)==before,'existing error changed')
    case('existing_error_preserved',error)
    for name,off,val in [('magic',0,0),('ABI',4,2),('header',8,64),('capacity',12,15),('rowbytes',60,8),('reserved',68,1),('array_id',64,16)]:
        def bad(f,off=off,val=val):f.put32(f.pool,off,val);check(f.call()is None and f.ctx.kind==7,'malformed pool accepted')
        case('reject_'+name,bad)
    case('unsupported_type_is_not_empty',lambda f:check(f.call(13)is None and f.ctx.kind==20,'unsupported type returned successful empty array'))
    def overflow(f):f.put64(f.irows,5*16+8,2**64-1);check(f.call()is None and f.ctx.kind==7,'overflowing row accepted')
    case('overflowing_list_rejected',overflow)
    def noninstance(f):f.ids[0]=4;check(f.call()is None and f.ctx.kind==7,'array accepted in raw instance-class list')
    case('noninstance_array_candidate_rejected',noninstance)
    def classarray(f):f.put64(f.types[4],16,C.addressof(f.types[10]));check(f.call()is None and f.ctx.kind==7,'wrong Class[] component accepted')
    case('canonical_Class_array_component_required',classarray)
    def null(f):check(f.call(receiver=0)is None and f.ctx.kind==4,'null receiver handling')
    case('null_receiver',null)
    def forged(f):check(f.call(receiver=f.other)is None and f.ctx.kind==7,'non-Class receiver accepted')
    case('noncanonical_receiver',forged)
    def oom(f):
        alloc=fn(runtime,'boom_heap_alloc',P,P,Q,U,Q)
        while alloc(f.heap,4096,0,123):pass
        while alloc(f.heap,1,0,123):pass
        check(f.call()is None and f.ctx.kind==3,'heap exhaustion must propagate OOM')
    case('typed_array_allocation_failure',oom)
    def concurrent(f):
        outputs=[];errors=[];lock=threading.Lock()
        def worker():
            try:
                ctx=B.B.Context();local=[f.call(ctx=ctx)for _ in range(16)];check(ctx.kind==0 and all(f.output(o)==[f.mirrors[3],f.mirrors[2]]for o in local),'concurrent canonical elements')
                with lock:outputs.extend(local)
            except BaseException as e:errors.append(repr(e))
        threads=[threading.Thread(target=worker)for _ in range(4)]
        for t in threads:t.start()
        for t in threads:t.join(10)
        check(not any(t.is_alive()for t in threads)and not errors and len(outputs)==len(set(outputs))==64,'concurrent arrays '+str(errors))
    case('four_threads_64_independent_typed_arrays',concurrent)
    return results
def main():
    cli=argparse.ArgumentParser(description=__doc__)
    for key in('output','runtime-dll','runtime-library'):cli.add_argument('--'+key,type=Path,required=True)
    a=cli.parse_args();out=a.output.resolve();check(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored output');out.mkdir()
    refs=[artifact(p)for p in(__file__,S.__file__,B.__file__,B.B.__file__,ROOT/'native/providers/class_permitted_subclasses.asm.inc',a.runtime_dll,a.runtime_library,B.TOOLS/'ml64.exe',B.TOOLS/'link.exe',B.SDK)]
    kernel=(ROOT/'native/providers/class_permitted_subclasses.asm.inc').read_text();(out/'service.asm').write_text('OPTION CASEMAP:NONE\n'+kernel+'\nEND\n')
    (out/'fixture.asm').write_text('OPTION CASEMAP:NONE\n.data?\nALIGN 8\nPUBLIC boom_java_class_pool,boom_provider_access_pool,boom_class_protection_domain_pool\nboom_java_class_pool BYTE 144 DUP(?)\nboom_provider_access_pool BYTE 192 DUP(?)\nboom_class_protection_domain_pool BYTE 64 DUP(?)\nEND\n')
    for name in('service','fixture'):
        r=subprocess.run([str(B.TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(out/(name+'.obj')),str(out/(name+'.asm'))],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60);(out/(name+'-ml64.log')).write_bytes(r.stdout);check(r.returncode==0,'ML64 '+name)
    dll=out/'class-permitted-subclasses.dll';r=subprocess.run([str(B.TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/DYNAMICBASE','/NXCOMPAT','/BREPRO','/OUT:'+str(dll),str(out/'service.obj'),str(out/'fixture.obj'),str(a.runtime_library),str(B.SDK),*['/EXPORT:'+n for n in('boom_class_permitted_subclasses_service','boom_java_class_pool','boom_provider_access_pool','boom_class_protection_domain_pool')]],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,timeout=60);(out/'link.log').write_bytes(r.stdout);check(r.returncode==0,'native fixture LINK')
    shutil.copyfile(a.runtime_dll,out/'boom-runtime.dll')
    with os.add_dll_directory(str(out)):
        runtime=C.WinDLL(str(out/'boom-runtime.dll'));native=C.WinDLL(str(dll));result=cases(runtime,native)
    check(all(artifact(ref['path'])==ref for ref in refs),'input changed')
    proof=dict(verified=True,scope='real ASM canonical Class and typed-array synthetic fixtures, not original Main or whole game',case_count=len(result),cases=result,inputs=refs,inputs_before_after_equal=True,DLL=artifact(dll),full_game_ready=False);(out/'verification.json').write_text(json.dumps(proof,indent=2)+'\n');print(json.dumps(dict(verified=True,cases=len(result))))
if __name__=='__main__':main()
