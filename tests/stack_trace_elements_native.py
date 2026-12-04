"""Production STE assembly with real heap/Class/String/interning runtime.

Metadata and name callbacks are controlled fixtures, not original Java bodies.
The test does not execute Minecraft or establish whole-runtime acceptance.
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
P,Q,U=C.c_void_p,C.c_uint64,C.c_uint32
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
B=load('ste_native_real_Class_fixture',ROOT/'tests/class_protection_domain_native.py')
S=load('ste_native_source',ROOT/'scripts/stack-trace-elements-source.py')
check,fn=B.check,B.fn
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:digest=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=digest))
def save(path,value):
    with Path(path).open('x',encoding='utf8',newline='\n')as stream:
        stream.write(value if isinstance(value,str)else json.dumps(value,indent=2)+'\n')
    return artifact(path)

def fixture_model():
    fields={symbol:dict(offset=offset)for offset,(_,_,symbol)in zip((0,8,16,24,32,40,48,56),S.FIELDS)}
    fields.update({key:dict(offset=value)for key,value in dict(STE_CLASS_LOADER=0,STE_CLASS_MODULE=8,
        STE_MODULE_NAME_FIELD=0,STE_MODULE_DESCRIPTOR=8,STE_DESCRIPTOR_VERSION=0,STE_DESCRIPTOR_RAW_VERSION=8,STE_VERSION_STRING=0).items()})
    return dict(fields=fields,layouts=dict(STE_MODULE_LAYOUT='fixture_module_layout',
        STE_DESCRIPTOR_LAYOUT='fixture_descriptor_layout',STE_VERSION_LAYOUT='fixture_version_layout'),
        callbacks=dict(STE_CLASS_NAME_CALLBACK=dict(symbol='fixture_class_name'),STE_LOADER_NAME_CALLBACK=dict(symbol='fixture_loader_name')))

class Fixture(B.Fixture):
    def __init__(self,rt,dll):
        super().__init__(rt,dll)
        self.ste_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,61,7,9))
        self.string_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,14,1,4))
        self.module_layout=(C.c_ubyte*24).in_dll(dll,'fixture_module_layout')
        self.descriptor_layout=(C.c_ubyte*24).in_dll(dll,'fixture_descriptor_layout')
        self.version_layout=(C.c_ubyte*24).in_dll(dll,'fixture_version_layout')
        self.loader_layout=self.buffer(struct.pack('<IIQII',0x4f424a43,2,8,1,1))
        self.put64(self.types[4],16,C.addressof(self.types[13]))
        rows=[]
        for layout,ident,size,refs in ((self.class_layout,1,24,3),(self.ste_layout,13,61,7),
            (self.module_layout,10,16,2),(self.descriptor_layout,11,16,2),(self.version_layout,12,8,1),
            (self.loader_layout,3,8,1),(self.string_layout,5,14,1)):
            rows.append(struct.pack('<QQIIQII',C.addressof(layout),C.addressof(self.types[ident]),ident,0,size,refs,0))
        rows.append(struct.pack('<QQIIQII',C.addressof(self.types[4]),C.addressof(self.types[4]),4,2,0,0,3))
        self.rrows=self.buffer(b''.join(rows));self.slots=(Q*64)();self.keep.append(self.slots)
        self.rmap=self.buffer(struct.pack('<4I3Q2I',0x52545950,2,len(rows),16,C.addressof(self.rrows),0,C.addressof(self.slots),63,0))
        check(fn(rt,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'real RTYP2 index')
        self.put64(self.jcls,40,C.addressof(self.rmap))
        self.literal=(C.c_ubyte*80).in_dll(dll,'fixture_string_pool')
        empty=self.buffer(bytes(2));entry=self.buffer(struct.pack('<QII',C.addressof(empty),0,0))
        roots=(Q*2)();states=(U*1)();self.keep.extend((roots,states))
        C.memmove(C.addressof(self.literal),struct.pack('<4I4Q4I2Q',0x4a534c50,1,1,1,C.addressof(entry),C.addressof(roots),
            C.addressof(states),C.addressof(self.string_layout),0,12,8,13,self.heap,0),80)
        self.copy=(C.c_ubyte*112).in_dll(dll,'fixture_copy_pool')
        self.put32(self.copy,4,2);self.put64(self.copy,16,C.addressof(self.cell));self.put64(self.copy,24,C.addressof(self.literal))
        self.put64(self.copy,104,C.cast(fn(dll,'boom_java_string_literal',P,P,P,U),P).value)
        self.name_pool=self.buffer(struct.pack('<4I4Q',0x4a434e50,1,0,0,0,C.addressof(self.literal),C.addressof(self.string_layout),0)+bytes(16))
        self.intern=(C.c_ubyte*96).in_dll(dll,'boom_java_string_intern_pool')
        self.intern_root=(Q*1)();self.keep.append(self.intern_root)
        for off,value in ((0,0x4a494e50),(4,1),(44,12),(48,8),(52,13),(80,32),(84,1)):self.put32(self.intern,off,value)
        for off,value in ((24,C.addressof(self.cell)),(32,C.addressof(self.string_layout)),(56,C.addressof(self.literal)),
            (64,C.addressof(self.name_pool)),(72,C.addressof(self.intern_root))):self.put64(self.intern,off,value)
        self.trace_rows=self.buffer(bytes(3*32))
        for i,(uid,flags,length)in enumerate(((101,0,16),(202,32,0),(303,0,4))):
            C.memmove(C.addressof(self.trace_rows)+i*32,struct.pack('<IIQIIQ',uid,flags,C.addressof(self.types[2]),length,2,0),32)
        self.trace=self.buffer(struct.pack('<6I3Q',0x5452504c,3,0,0xffffffff,3,0,C.addressof(self.trace_rows),0,0))
        self.records=self.buffer(bytes(3*64));self.record_by_uid={}
        for i,(uid,flags,length,name,lines,file)in enumerate(((101,0,16,'run',[(0,11),(4,20),(5,22),(12,33)],'Example.java'),
            (202,32,0,'nativeLeaf',[],'Example.java'),(303,0,4,'unknown',[],None))):
            def utf(value):return self.buffer(value.encode('utf-16le'))if value is not None else None
            n=utf(name);f=utf(file);l=self.buffer(b''.join(struct.pack('<II',*row)for row in lines))if lines else None
            at=C.addressof(self.records)+i*64;self.record_by_uid[uid]=at
            C.memmove(at,struct.pack('<4I4Q4I',uid,2,flags,length,C.addressof(self.trace_rows)+i*32,C.addressof(n),
                C.addressof(l)if l else 0,C.addressof(f)if f else 0,len(name),len(file)if file else 0,len(lines),0),64)
        self.ste_pool=(C.c_ubyte*96).in_dll(dll,S.POOL)
        C.memmove(C.addressof(self.ste_pool),struct.pack('<4I10Q',0x50455453,1,3,128,C.addressof(self.cell),C.addressof(self.trace),
            C.addressof(self.jcls),C.addressof(self.rmap),C.addressof(self.copy),C.addressof(self.records),C.addressof(self.ste_layout),C.addressof(self.types[4]),0,0),96)
        self.class_name=self.string('example.Worker');self.loader_name=self.string('app');self.module_name=self.string('example.module');self.version_name=self.string('1.2.3')
        version=self.object(self.version_layout);self.refs(version,self.version_name,0,single=True)
        descriptor=self.object(self.descriptor_layout);self.refs(descriptor,version,0)
        self.module=self.object(self.module_layout);self.refs(self.module,self.module_name,descriptor)
        self.named_loader=self.object(self.loader_layout);self.refs(self.named_loader,self.loader_name,0,single=True)
        self.class_fields(self.named_loader,self.module)
        self.ctx.pc,self.ctx.method,self.ctx.depth,self.ctx.opaque=123,321,0,0x1122334455667788

    def refs(self,oop,first,second,*,single=False):
        argv=(Q*3)(oop,first,second)
        fn(self.dll,'fixture_reference_one'if single else'fixture_reference_fields',P,P,P)(C.byref(self.ctx),argv)
    def class_fields(self,loader,module):
        argv=(Q*4)(self.mirrors[2],loader,module,self.class_name)
        fn(self.dll,'fixture_class_fields',P,P,P)(C.byref(self.ctx),argv)
    def object(self,layout):
        value=fn(self.rt,'boom_object_new',P,P,P,P)(self.heap,C.addressof(layout),C.byref(self.ctx))
        check(value and not self.ctx.kind,'real normal object');return value
    def string(self,text):
        units=self.buffer(text.encode('utf-16le'))
        value=fn(self.rt,'boom_java_property_copy',P,P,P,P,U)(C.byref(self.ctx),C.addressof(self.copy),C.addressof(units),len(text))
        check(value and not self.ctx.kind,'real normal String construction');return value
    @staticmethod
    def text(oop):
        if not oop:return None
        value=Q.from_address(oop).value;coder=C.c_ubyte.from_address(oop+12).value
        size=Q.from_address(value-16).value
        return C.string_at(value,size).decode('utf-16le'if coder else'latin1')
    def backtrace(self,frames):
        value=fn(self.rt,'boom_array_new',P,P,U,U,P)(self.heap,len(frames)+2,11,C.byref(self.ctx))
        check(value and not self.ctx.kind,'real long[] backtrace')
        values=[0x142545243,C.addressof(self.trace),*((uid<<32)|pc for uid,pc in frames)]
        for i,word in enumerate(values):fn(self.rt,'boom_array_store',Q,P,U,Q,U,P)(value,i,word,11,C.byref(self.ctx))
        return value
    def elements(self,count):
        lengths=(Q*1)(count)
        value=fn(self.rt,'boom_typed_multi_new',P,P,P,P,U,P)(self.heap,lengths,C.addressof(self.types[4]),1,C.byref(self.ctx))
        check(value and not self.ctx.kind,'real StackTraceElement[]')
        for index in range(count):
            element=self.object(self.ste_layout);argv=(Q*3)(value,index,element)
            # The fixture helper below performs the managed reference store.
            fn(self.dll,'fixture_array_element',None,P,P)(C.byref(self.ctx),argv)
        return value
    def invoke(self,array,backtrace,depth,ctx=None,op=0):
        argv=(Q*3)(array,backtrace,depth&0xffffffff)
        return fn(self.dll,S.SERVICE,Q,P,P,P,U)(C.byref(ctx or self.ctx),argv,C.addressof(self.ste_pool),op)

def cases(f):
    out=[]
    def case(name,action,kind=0):
        f.ctx.kind=f.ctx.pending=0;before=bytes(f.ctx)
        action()
        check(f.ctx.kind==kind,'kind: '+name+' '+bytes(f.ctx).hex())
        check(bytes(f.ctx)[4:]==before[4:],'origin/depth/pending/opaque unchanged: '+name)
        out.append(dict(case=name,verified=True))
    def values():
        trace=f.backtrace([(101,7),(202,0),(303,1)]);array=f.elements(3)
        check(f.invoke(array,trace,3)==0,'void native result')
        check(not f.ctx.kind,'successful real STE materialization '+bytes(f.ctx).hex())
        for index,name,file,line in ((0,'run','Example.java',22),(1,'nativeLeaf','Example.java',-2),(2,'unknown',None,-1)):
            element=Q.from_address(array+index*8).value
            check(Q.from_address(element).value==f.mirrors[2],'canonical declaring Class')
            check([f.text(Q.from_address(element+at).value)for at in (8,16,24,32,40,48)]==
                ['app','example.module','1.2.3','example.Worker',name,file],'real field values')
            check(C.c_int32.from_address(element+56).value==line,'native/Java/unknown source line')
            check(C.c_ubyte.from_address(element+60).value==0,'original format byte untouched')
        return array
    case('Java_native_unknown_source_fields',values)
    def repeat():
        first=values();second=values()
        for index in range(3):
            a=Q.from_address(first+index*8).value;b=Q.from_address(second+index*8).value
            check(Q.from_address(a+40).value==Q.from_address(b+40).value,'actual method-name interning')
            check(Q.from_address(a+48).value==Q.from_address(b+48).value,'actual source-file interning')
    case('canonical_String_identities',repeat)
    def line_boundaries():
        for pc,line in ((0,11),(3,11),(4,20),(5,22),(11,22),(12,33),(15,33)):
            array=f.elements(1);trace=f.backtrace([(101,pc)])
            f.invoke(array,trace,1)
            check(not f.ctx.kind and C.c_int32.from_address(Q.from_address(array).value+56).value==line,'real exact/in-between BCI result')
    case('exact_and_in_between_line_boundaries',line_boundaries)
    case('empty_backtrace',lambda:f.invoke(f.elements(0),f.backtrace([]),0))
    case('null_result_array',lambda:f.invoke(0,f.backtrace([]),0),4)
    case('null_backtrace',lambda:f.invoke(f.elements(0),0,0),4)
    case('array_depth_mismatch',lambda:f.invoke(f.elements(1),f.backtrace([]),0),5)
    case('missing_method',lambda:f.invoke(f.elements(1),f.backtrace([(404,0)]),1),20)
    case('invalid_Java_BCI',lambda:f.invoke(f.elements(1),f.backtrace([(101,16)]),1),7)
    case('invalid_native_BCI',lambda:f.invoke(f.elements(1),f.backtrace([(202,1)]),1),7)
    case('unsupported_operation',lambda:f.invoke(f.elements(0),f.backtrace([]),0,op=1),7)
    for kind,pending in ((7,0),(16,f.mirrors[2]),(0,f.mirrors[2])):
        f.ctx.kind,f.ctx.pending=kind,pending;before=bytes(f.ctx)
        check(f.invoke(0,0,0)==0 and bytes(f.ctx)==before,'incoming failure preserved')
        out.append(dict(case='incoming_'+str(kind)+'_'+str(bool(pending)),verified=True))
    f.ctx.kind=f.ctx.pending=0
    array=f.elements(1);trace=f.backtrace([(101,4)])
    U.in_dll(f.dll,'fixture_callback_kind').value=20
    case('callback_failure',lambda:f.invoke(array,trace,1),20)
    U.in_dll(f.dll,'fixture_callback_kind').value=0
    f.ctx.kind=0
    worker_arrays=[f.elements(1)for _ in range(4)]
    def worker(index):
        ctx=type(f.ctx)();ctx.pc,ctx.method,ctx.opaque=200+index,300+index,0x1122334400000000+index
        before=bytes(ctx)
        for _ in range(32):
            check(f.invoke(worker_arrays[index],trace,1,ctx=ctx)==0 and bytes(ctx)==before,'concurrent Context and native result')
        return 32
    with ThreadPoolExecutor(max_workers=4)as pool:check(sum(pool.map(worker,range(4)))==128,'four assembly callers')
    out.append(dict(case='four_threads_distinct_domains',requests=128,verified=True))
    return out

def main(args):
    out=args.output.resolve();check(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored output');out.mkdir(parents=True)
    fixture=ROOT/'tests/fixtures/stack_trace_elements.asm';literal=ROOT/'native/kernels/java_string_literals.inc'
    paths=[Path(__file__),Path(B.__file__),Path(B.B.__file__),Path(S.__file__),S.KERNEL,fixture,literal,args.runtime,args.runtime_library,
        TOOLS/'ml64.exe',TOOLS/'link.exe',SDK/'kernel32.lib',SDK/'synchronization.lib']
    inputs=[artifact(path)for path in paths]
    sources=[save(out/'service.asm',S.runtime(fixture_model())),artifact(fixture),save(out/'literal.asm',literal.read_text()+'\nEND\n')]
    objects=[]
    for i,source in enumerate(sources):
        obj=out/(str(i)+'.obj');log=out/(str(i)+'-ml.log')
        process=subprocess.run([str(TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),source['path']],capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        log.write_bytes(process.stdout+process.stderr);check(process.returncode==0,'fixture assembler '+str(i));objects.append(artifact(obj))
    exports=[S.SERVICE,S.POOL,'boom_java_class_pool','boom_provider_access_pool','boom_class_protection_domain_pool',
        'fixture_string_pool','fixture_copy_pool','boom_java_string_intern_pool','boom_java_string_literal','fixture_callback_kind',
        'fixture_class_fields','fixture_reference_fields','fixture_reference_one','fixture_module_layout','fixture_descriptor_layout','fixture_version_layout','fixture_array_element']
    image=out/'ste.dll';command=[str(TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/NODEFAULTLIB','/MACHINE:X64',
        '/OUT:'+str(image),*[row['path']for row in objects],str(args.runtime_library),str(SDK/'kernel32.lib'),str(SDK/'synchronization.lib'),*['/EXPORT:'+n for n in exports]]
    save(out/'link-command.json',command)
    process=subprocess.run(command,capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
    (out/'link.log').write_bytes(process.stdout+process.stderr);check(process.returncode==0,'fixture LINK')
    with os.add_dll_directory(str(args.runtime.resolve().parent)):
        rt=C.WinDLL(str(args.runtime.resolve()));dll=C.WinDLL(str(image));f=Fixture(rt,dll)
        try:result=cases(f)
        finally:f.close()
    check(inputs==[artifact(path)for path in paths],'exact consumed inputs before/after native execution')
    proof=save(out/'verification.json',dict(verified=True,case_count=len(result),cases=result,image=artifact(image),sources=sources,objects=objects,
        inputs=inputs,inputs_before_after_equal=True,heap_closed=True,original_Java_callbacks_executed=False,full_game_ready=False))
    print(json.dumps(proof),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','runtime-library','output'):parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
