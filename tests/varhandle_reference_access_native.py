"""Reference access dispatcher on real assembly heap/Class/cast/throw services.

Mode callbacks and WMT constructor are controlled ASM fixtures. This test does
not claim original Java mode or memory-order acceptance; the actual graph
retains their separately Source-qualified original Java/Unsafe implementations.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
TOOLS=Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK=Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
U,Q,P=C.c_uint32,C.c_uint64,C.c_void_p
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
B=load('reference_access_Class_fixture',ROOT/'tests/class_protection_domain_native.py')
S=load('reference_access_source',ROOT/'scripts/varhandle-reference-access-source.py')
check,fn=B.check,B.fn
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
def save(path,value):
    with Path(path).open('x',encoding='utf8',newline='\n')as stream:
        stream.write(value if isinstance(value,str)else json.dumps(value,indent=2)+'\n')
    return artifact(path)

class Fixture(B.Fixture):
    def __init__(self,rt,dll):
        super().__init__(rt,dll)
        self.layouts={name:(C.c_ubyte*24).in_dll(dll,'fixture_'+name+'_layout')for name in('vh','readonly','bean','value','wmt')}
        self.put32(self.types[14],8,1);self.put32(self.types[2],12,1)
        for ident in(1,3,10,11,12,13,14):
            parent=12 if ident==11 else 2
            self.put64(self.types[ident],16,C.addressof(self.types[parent]))
            ancestor_ids=(12,2)if ident==11 else(2,)
            array=self.buffer(b''.join(struct.pack('<Q',C.addressof(self.types[i]))for i in ancestor_ids))
            self.put64(self.types[ident],24,C.addressof(array));self.put32(self.types[ident],32,len(ancestor_ids))
        rows=[]
        for layout,ident,size,refs in((self.class_layout,1,24,3),(self.layouts['value'],2,0,0),(self.other_layout,3,8,0),
            (self.layouts['bean'],10,8,1),(self.layouts['wmt'],11,8,1),(self.pd_layout,12,8,0),
            (self.layouts['vh'],13,33,2),(self.layouts['readonly'],14,33,2)):
            rows.append(struct.pack('<QQIIQII',C.addressof(layout),C.addressof(self.types[ident]),ident,0,size,refs,0))
        self.rrows=self.buffer(b''.join(rows));self.slots=(Q*64)();self.keep.append(self.slots)
        self.rmap=self.buffer(struct.pack('<4I3Q2I',0x52545950,2,len(rows),16,C.addressof(self.rrows),0,C.addressof(self.slots),63,0))
        check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'real reference RTYP2 index')
        self.put64(self.jcls,40,C.addressof(self.rmap))
        self.value=self.new(self.layouts['value']);self.other_value=self.new(self.other_layout)
        self.bean=self.new(self.layouts['bean']);self.handle=self.new(self.layouts['vh']);self.readonly=self.new(self.layouts['readonly'])
        self.prepare(self.handle,False);self.prepare(self.readonly,False)
        self.sites=self.buffer(bytes(10*32));self.site_by_mode={}
        for index,(mode,args,ret,other)in enumerate(((1,1,2,2),(2,2,0,2),(3,1,2,2),(4,2,0,2),(5,1,2,2),(6,2,0,2),(7,1,2,2),(8,2,0,2),(1,1,0,0xffffffff),(1,1,2,3))):
            at=C.addressof(self.sites)+index*32
            C.memmove(at,struct.pack('<8I',100,index,182,mode,10,other,args,ret),32)
            self.site_by_mode[(mode,index if index>=8 else 0)]=at
        self.dispatch=self.buffer(bytes(12*64));index=0
        for mode in range(1,9):
            read=mode in(1,3,5,7)
            for cid in((13,14)if read else(13,)):
                callback='fixture_get'if read else'fixture_set_volatile'if mode==4 else'fixture_set'
                address=lambda name:C.cast(fn(dll,name,Q),P).value
                C.memmove(C.addressof(self.dispatch)+index*64,struct.pack('<II5Q4I',mode,cid,address(callback),
                    C.addressof(self.layouts['vh'if cid==13 else'readonly']),address('fixture_exact_address'),
                    address('fixture_receiver_address'),address('fixture_field_address'),1 if read else 2,2 if read else 0,1,0),64)
                index+=1
        self.pool=(C.c_ubyte*160).in_dll(dll,'fixture_access_pool')
        wmt=C.addressof((C.c_ubyte*64).in_dll(dll,'fixture_wmt_class'))
        ctor=C.cast(fn(dll,'fixture_wmt_constructor',Q,P,P),P).value
        C.memmove(C.addressof(self.pool),struct.pack('<4I5Q4I4Q7Q',0x50415256,1,160,10,C.addressof(self.cell),C.addressof(self.rmap),
            C.addressof(self.jcls),C.addressof(self.sites),C.addressof(self.dispatch),12,32,64,0,wmt,C.addressof(self.layouts['wmt']),ctor,C.addressof(self.types[12]),*([0]*7)),160)
        self.ctx.pc,self.ctx.method,self.ctx.depth,self.ctx.opaque=123,321,0,0x1122334455667788
    def new(self,layout):
        value=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(layout),C.byref(self.ctx))
        check(value and not self.ctx.kind,'actual normal fixture object');return value
    def prepare(self,handle,exact):
        args=(Q*4)(handle,self.mirrors[10],self.mirrors[2],int(exact))
        fn(self.dll,'fixture_prepare_handle',Q,P,P)(C.byref(self.ctx),args)
    def call(self,mode,*,value=None,handle=None,bean=None,site_index=0,ctx=None):
        args=(Q*3)(self.handle if handle is None else handle,self.bean if bean is None else bean,self.value if value is None else value)
        return fn(self.dll,S.SERVICE,Q,P,P,P,P)(C.byref(ctx or self.ctx),args,C.addressof(self.pool),self.site_by_mode[mode,site_index])

def cases(f):
    results=[]
    def case(name,action,kind=0):
        f.ctx.kind=f.ctx.pending=0;before=bytes(f.ctx)
        action()
        check(f.ctx.kind==kind,'Context kind '+name+': '+bytes(f.ctx).hex())
        check(bytes(f.ctx)[4:16]==before[4:16]and f.ctx.opaque==0x1122334455667788,'origin/depth/opaque preserved '+name)
        results.append(dict(case=name,verified=True))
    for exact in(False,True):
        f.prepare(f.handle,exact)
        for write,read in((2,1),(4,3),(6,5),(8,7)):
            def roundtrip(write=write,read=read):
                stored=f.call(write);value=f.call(read)
                check(stored==0 and value==f.value,'mode target and reference result '+repr((exact,write,read,stored,value,f.value,Q.from_address(f.bean).value,bytes(f.ctx).hex())))
                check(f.call(write,value=0)==0 and f.call(read)==0,'null is a successful reference result')
            case(f'eight_modes_exact{exact}_{write}',roundtrip)
    f.prepare(f.handle,False)
    case('readonly_family_read',lambda:check(f.call(2)==0 and f.call(1,handle=f.readonly)==f.value,'read/write layout and inherited read target'))
    case('nonexact_void_read_discards_result',lambda:check(f.call(1,site_index=8)==0,'nonexact void result'))
    def exact_void():
        f.prepare(f.handle,True);f.call(1,site_index=8)
        check(f.ctx.pending,'typed WMT object')
    case('exact_void_read_is_typed_WMT',exact_void,16)
    f.ctx.kind=f.ctx.pending=0;f.prepare(f.handle,False)
    case('reference_return_cast_success',lambda:check(f.call(2,value=f.other_value)==0 and f.call(1,site_index=9)==f.other_value,'nominal return subtype cast'))
    case('reference_return_cast_failure',lambda:(f.call(2),f.call(1,site_index=9)),12)
    f.ctx.kind=f.ctx.pending=0;f.prepare(f.handle,True)
    case('exact_reference_return_is_typed_WMT',lambda:f.call(1,site_index=9),16)
    f.ctx.kind=f.ctx.pending=0;f.prepare(f.handle,False)
    case('null_VarHandle',lambda:f.call(2,handle=0),4)
    case('readonly_write_not_fabricated',lambda:f.call(2,handle=f.readonly),20)
    U.in_dll(f.dll,'fixture_callback_kind').value=20
    case('callback_failure_propagates',lambda:f.call(2),20)
    U.in_dll(f.dll,'fixture_callback_kind').value=0
    for kind,pending in((7,0),(16,f.value),(0,f.value)):
        f.ctx.kind,f.ctx.pending=kind,pending;before=bytes(f.ctx)
        check(f.call(2)==0 and bytes(f.ctx)==before,'all incoming Context bytes preserved')
        results.append(dict(case=f'incoming_{kind}_{bool(pending)}',verified=True))
    f.ctx.kind=f.ctx.pending=0
    beans=[f.new(f.layouts['bean'])for _ in range(4)]
    def worker(index):
        ctx=type(f.ctx)();ctx.pc,ctx.method,ctx.opaque=200+index,300+index,0x1122334400000000+index
        before=bytes(ctx)
        for _ in range(128):
            for write,read in((2,1),(4,3),(6,5),(8,7)):
                check(f.call(write,bean=beans[index],ctx=ctx)==0 and f.call(read,bean=beans[index],ctx=ctx)==f.value,'parallel bridge roundtrip')
                check(bytes(ctx)==before,'worker Context preserved')
        return 1024
    with ThreadPoolExecutor(max_workers=4)as pool:check(sum(pool.map(worker,range(4)))==4096,'four concurrent dispatcher callers')
    results.append(dict(case='four_threads_distinct_domains_and_receivers',calls=4096,verified=True))
    return results

def main(args):
    out=args.output.resolve();check(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored native output');out.mkdir(parents=True)
    fixture=ROOT/'tests/fixtures/varhandle_reference_access.asm'
    paths=[Path(__file__),Path(B.__file__),Path(B.B.__file__),Path(S.__file__),S.KERNEL,fixture,args.runtime,args.runtime_library,
        TOOLS/'ml64.exe',TOOLS/'link.exe',SDK/'kernel32.lib']
    inputs=[artifact(path)for path in paths]
    imports=['boom_heap_contains','boom_runtime_row','boom_object_check','boom_java_class_typeid','boom_class_ensure32',
        'boom_object_new','boom_exception_set32','boom_runtime_cast']
    text='option casemap:none\n'+''.join('EXTERN '+name+':PROC\n'for name in imports)+S.KERNEL.read_text()+'\nEND\n'
    sources=[save(out/'runtime.asm',text),artifact(fixture)];objects=[]
    for i,source in enumerate(sources):
        obj=out/(str(i)+'.obj');process=subprocess.run([str(TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),source['path']],capture_output=True,
            timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        (out/(str(i)+'-ml.log')).write_bytes(process.stdout+process.stderr);check(process.returncode==0,'fixture ML64');objects.append(artifact(obj))
    exports=[S.SERVICE,'boom_java_class_pool','boom_provider_access_pool','boom_class_protection_domain_pool','fixture_access_pool',
        'fixture_wmt_class','fixture_vh_layout','fixture_readonly_layout','fixture_bean_layout','fixture_value_layout','fixture_wmt_layout',
        'fixture_get','fixture_set','fixture_set_volatile','fixture_exact_address','fixture_receiver_address','fixture_field_address',
        'fixture_wmt_constructor','fixture_prepare_handle','fixture_callback_kind']
    image=out/'reference-access.dll';command=[str(TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB',
        '/OUT:'+str(image),*[r['path']for r in objects],str(args.runtime_library),str(SDK/'kernel32.lib'),*['/EXPORT:'+name for name in exports]]
    save(out/'link-command.json',command);process=subprocess.run(command,capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
    (out/'link.log').write_bytes(process.stdout+process.stderr);check(process.returncode==0,'fixture LINK')
    with os.add_dll_directory(str(args.runtime.resolve().parent)):
        rt=C.WinDLL(str(args.runtime.resolve()));dll=C.WinDLL(str(image));f=Fixture(rt,dll)
        try:records=cases(f)
        finally:f.close()
    check(inputs==[artifact(path)for path in paths],'native inputs unchanged')
    proof=save(out/'verification.json',dict(verified=True,case_count=len(records),cases=records,sources=sources,objects=objects,image=artifact(image),
        inputs=inputs,inputs_before_after_equal=True,heap_closed=True,original_Java_mode_and_WMT_ctor_executed=False,
        original_memory_mode_acceptance_claimed=False,full_game_ready=False))
    print(json.dumps(proof),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('runtime','runtime-library','output'):parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
