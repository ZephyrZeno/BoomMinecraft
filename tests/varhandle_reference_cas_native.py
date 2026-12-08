"""VRCB five-mode dispatcher with real ASM heap/Class/exception services.

Callbacks use a controlled locked CAS, not original Java/Unsafe implementations.
These cases prove dispatcher routing, Context handling and concurrent isolation;
original mode and memory-order acceptance requires separate actual-image evidence.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import threading
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
U,Q,P=C.c_uint32,C.c_uint64,C.c_void_p
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
A=load('reference_cas_access_fixture',ROOT/'tests/varhandle_reference_access_native.py')
S=load('reference_cas_source',ROOT/'scripts/varhandle-reference-cas-source.py')
check,fn,artifact,save=A.check,A.fn,A.artifact,A.save
SERVICE='boom_varhandle_reference_cas'

class Fixture(A.Fixture):
    def __init__(self,rt,dll):
        super().__init__(rt,dll)
        self.sites=self.buffer(bytes(9*32));self.dispatch=self.buffer(bytes(5*64))
        for index in range(9):
            mode=index+1 if index<5 else 3
            ids=[10,2,2]if index!=5 else[10,3,3]
            if index==6:mode=6
            if index==7:ids[2]=16
            C.memmove(C.addressof(self.sites)+index*32,struct.pack('<8I',100,index,184 if index==8 else 182,mode,*ids,1),32)
        address=lambda name:C.cast(fn(dll,name,Q),P).value
        for mode in range(1,6):
            C.memmove(C.addressof(self.dispatch)+(mode-1)*64,struct.pack('<II5Q4I',mode,13,address('fixture_cas_mode'+str(mode)),
                C.addressof(self.layouts['vh']),address('fixture_exact_address'),address('fixture_receiver_address'),address('fixture_field_address'),3,1,1,0),64)
        wmt=C.addressof((C.c_ubyte*64).in_dll(dll,'fixture_wmt_class'))
        C.memmove(C.addressof(self.pool),struct.pack('<4I5Q4I4Q7Q',0x42435256,1,160,9,C.addressof(self.cell),C.addressof(self.rmap),
            C.addressof(self.jcls),C.addressof(self.sites),C.addressof(self.dispatch),5,32,64,0,wmt,C.addressof(self.layouts['wmt']),address('fixture_wmt_constructor'),C.addressof(self.types[12]),*([0]*7)),160)
    def cas(self,mode=1,*,expected=0,value=None,bean=None,handle=None,site=None,ctx=None,site_delta=0):
        argv=(Q*4)(self.handle if handle is None else handle,self.bean if bean is None else bean,expected,self.value if value is None else value)
        return fn(self.dll,SERVICE,Q,P,P,P,P)(C.byref(self.ctx if ctx is None else ctx),argv,C.addressof(self.pool),C.addressof(self.sites)+(mode-1 if site is None else site)*32+site_delta)

def cases(f):
    records=[]
    def case(label,body,kind=0):
        f.ctx.kind=f.ctx.pending=0;f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque=123,321,3,0x1122334455667788
        before=bytes(f.ctx);answer=body()
        check(f.ctx.kind==kind,label+' Context kind')
        if kind==0:check(bytes(f.ctx)==before,label+' complete Context')
        records.append(dict(case=label,kind=kind,verified=True));return answer
    for exact in(False,True):
        f.prepare(f.handle,exact)
        for mode in range(1,6):
            bean=f.new(f.layouts['bean'])
            case(f'mode{mode}_exact{exact}_success',lambda:check(f.cas(mode,bean=bean)==1,'CAS success'))
            case(f'mode{mode}_exact{exact}_mismatch',lambda:check(f.cas(mode,bean=bean)==0,'CAS mismatch'))
            case(f'mode{mode}_exact{exact}_clear',lambda:check(f.cas(mode,bean=bean,expected=f.value,value=0)==1,'CAS NULL new value'))
    case('exact_coordinate_mismatch_real_Throwable',lambda:f.cas(site=5),16)
    check(f.ctx.pending,'real WMT fixture object required')
    f.ctx.kind=f.ctx.pending=0;f.prepare(f.handle,False)
    case('nonexact_coordinate_delegation',lambda:check(f.cas(site=5)==1,'unchanged argv delegation'))
    case('null_VarHandle',lambda:f.cas(handle=0),4)
    case('read_only_family_deferred',lambda:f.cas(handle=f.readonly),20)
    case('different_runtime_family_deferred',lambda:f.cas(handle=f.bean),20)
    case('unknown_mode_deferred',lambda:f.cas(site=6),20)
    case('coordinate_TYPE_out_of_bounds',lambda:f.cas(site=7),7)
    case('wrong_opcode',lambda:f.cas(site=8),7)
    case('misaligned_site',lambda:f.cas(site_delta=1),7)
    case('site_outside_directory',lambda:f.cas(site=9),7)
    U.in_dll(f.dll,'fixture_callback_kind').value=20
    case('callback_first_error_preserved',lambda:f.cas(),20)
    U.in_dll(f.dll,'fixture_callback_kind').value=0
    for kind,pending in[(7,0),(16,f.value),(0,f.value)]:
        f.ctx.kind,f.ctx.pending=kind,pending;before=bytes(f.ctx);counts=bytes((Q*5).in_dll(f.dll,'fixture_cas_mode_calls'))
        check(f.cas()==0 and bytes(f.ctx)==before and bytes((Q*5).in_dll(f.dll,'fixture_cas_mode_calls'))==counts,'incoming Context bypass')
        records.append(dict(case=f'incoming_kind{kind}_pending{bool(pending)}',verified=True))
    f.ctx.kind=f.ctx.pending=0
    for offset,value in[(0,0),(4,2),(8,159),(12,0),(56,0),(60,31),(64,63),(68,1),(104,1)]:
        old=U.from_address(C.addressof(f.pool)+offset).value;U.from_address(C.addressof(f.pool)+offset).value=value
        try:case(f'bad_pool_D{offset}',lambda:f.cas(),7)
        finally:U.from_address(C.addressof(f.pool)+offset).value=old
    for offset,value in[(48,2),(52,0),(56,0),(60,1)]:
        old=U.from_address(C.addressof(f.dispatch)+offset).value;U.from_address(C.addressof(f.dispatch)+offset).value=value
        try:case(f'bad_dispatch_D{offset}',lambda:f.cas(),7)
        finally:U.from_address(C.addressof(f.dispatch)+offset).value=old
    f.ctx.kind=f.ctx.pending=0
    beans=[[f.new(f.layouts['bean'])for _ in range(16)]for _ in range(5)];barrier=threading.Barrier(8)
    def worker(index):
        ctx=type(f.ctx)();ctx.pc,ctx.method,ctx.depth,ctx.opaque=200+index,300+index,4,0x1234567800000000+index
        before=bytes(ctx);answers=[]
        for mode in range(1,6):
            for bean in beans[mode-1]:
                barrier.wait(timeout=30);answer=f.cas(mode,bean=bean,ctx=ctx)
                check(answer in(0,1)and bytes(ctx)==before,'parallel CAS Context/result');answers.append(answer);barrier.wait(timeout=30)
        return dict(thread=threading.get_native_id(),answers=answers)
    with ThreadPoolExecutor(max_workers=8)as pool:workers=list(pool.map(worker,range(8)))
    check(len({r['thread']for r in workers})==8 and all(sum(r['answers'][i]for r in workers)==1 for i in range(80)),'one winner in each actual contended fixture CAS')
    check(all(Q.from_address(bean).value==f.value for row in beans for bean in row),'actual published fixture reference')
    counts=list((Q*5).in_dll(f.dll,'fixture_cas_mode_calls'));check(all(n>=128 for n in counts),'all five callback rows executed')
    records.append(dict(case='eight_threads_five_modes_80_contended_cells',calls=640,workers=workers,mode_callback_counts=counts,verified=True))
    return records

def main(args):
    out=args.output.resolve();check(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored native output');out.mkdir(parents=True)
    fixtures=[ROOT/'tests/fixtures/varhandle_reference_access.asm',ROOT/'tests/fixtures/varhandle_reference_cas.asm']
    paths=[Path(__file__),Path(A.__file__),Path(A.B.__file__),Path(A.B.B.__file__),Path(S.__file__),S.FRAGMENT,*fixtures,args.runtime,args.runtime_library,A.TOOLS/'ml64.exe',A.TOOLS/'link.exe',A.SDK/'kernel32.lib']
    inputs=[artifact(path)for path in paths]
    imports=['boom_heap_contains','boom_runtime_row','boom_object_check','boom_java_class_typeid','boom_class_ensure32','boom_object_new','boom_exception_set32']
    source='option casemap:none\n'+''.join('EXTERN '+name+':PROC\n'for name in imports)+S.FRAGMENT.read_text()+'\nEND\n'
    sources=[save(out/'runtime.asm',source),*[artifact(p)for p in fixtures]];objects=[]
    for index,row in enumerate(sources):
        obj=out/(str(index)+'.obj');r=subprocess.run([str(A.TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),row['path']],capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        (out/(str(index)+'-ml.log')).write_bytes(r.stdout+r.stderr);check(r.returncode==0,'fixture ML64');objects.append(artifact(obj))
    exports=[SERVICE,'boom_java_class_pool','boom_provider_access_pool','boom_class_protection_domain_pool','fixture_access_pool','fixture_wmt_class','fixture_vh_layout','fixture_readonly_layout','fixture_bean_layout','fixture_value_layout','fixture_wmt_layout','fixture_exact_address','fixture_receiver_address','fixture_field_address','fixture_wmt_constructor','fixture_prepare_handle','fixture_callback_kind','fixture_get','fixture_set','fixture_set_volatile','fixture_cas_mode_calls',*['fixture_cas_mode'+str(i)for i in range(1,6)]]
    image=out/'reference-cas.dll';command=[str(A.TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(image),*[r['path']for r in objects],str(args.runtime_library),str(A.SDK/'kernel32.lib'),*['/EXPORT:'+name for name in exports]]
    save(out/'link-command.json',command);r=subprocess.run(command,capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW);(out/'link.log').write_bytes(r.stdout+r.stderr);check(r.returncode==0,'fixture LINK')
    with os.add_dll_directory(str(args.runtime.resolve().parent)):
        rt=C.WinDLL(str(args.runtime.resolve()));dll=C.WinDLL(str(image));f=Fixture(rt,dll)
        try:records=cases(f)
        finally:f.close()
    check(inputs==[artifact(path)for path in paths],'native inputs unchanged')
    proof=save(out/'verification.json',dict(verified=True,case_count=len(records),cases=records,sources=sources,objects=objects,image=artifact(image),inputs=inputs,inputs_before_after_equal=True,heap_closed=True,concurrent_calls=640,original_Java_mode_and_WMT_ctor_executed=False,original_memory_mode_acceptance_claimed=False,full_game_ready=False))
    print(json.dumps(proof),flush=True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('runtime','runtime-library','output'):p.add_argument('--'+name,type=Path,required=True)
    main(p.parse_args())
