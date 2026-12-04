"""Context32 exception-domain regression with the actual assembly runtime.

Real canonical Class mirrors, RTYP2 index, heap allocations, typed arrays and
shadow frames execute. Only metadata is synthetic and Class initialization is
precompleted. This does not execute original Java or establish game startup.
The two old-source DLL variants must reproduce the clean-null regression.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes as C
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
U, Q, P = C.c_uint32, C.c_uint64, C.c_void_p


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


B = load('reflection_context_Class_fixture', ROOT/'tests/class_protection_domain_native.py')
S = load('reflection_context_original_facade', ROOT/'scripts/reflection-array-source.py')
check, fn = B.check, B.fn


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def save(path, value):
    with Path(path).open('x', encoding='utf8', newline='\n') as stream:
        stream.write(value if isinstance(value, str) else json.dumps(value, indent=2)+'\n')
    return artifact(path)


class Fixture(B.Fixture):
    def __init__(self, runtime, dll):
        super().__init__(runtime, dll)
        # Existing controlled sixteen-type fixture supplies real canonical mirrors.
        self.put32(self.types[0], 12, 4)  # int primitive marker
        self.put32(self.types[15], 12, 8)  # void
        rows=C.string_at(C.addressof(self.rrows), 3*40)
        rows += struct.pack('<QQIIQII',266,C.addressof(self.types[6]),6,1,0,0,2)
        for ident in (4, 14):
            rows += struct.pack('<QQIIQII',C.addressof(self.types[ident]),C.addressof(self.types[ident]),ident,2,0,0,3)
        self.rrows=self.buffer(rows)
        self.slots=(Q*64)();self.keep.append(self.slots)
        self.rmap=self.buffer(struct.pack('<4I3Q2I',0x52545950,2,6,16,C.addressof(self.rrows),0,C.addressof(self.slots),63,0))
        check(fn(runtime,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.rmap),C.byref(self.ctx))==0,'real RTYP2 index')
        self.put64(self.jcls,40,C.addressof(self.rmap))
        raw=bytearray(16*16)
        for component, array, rank in ((0,6,0),(10,4,0),(4,14,1)):
            struct.pack_into('<QII',raw,16*component,C.addressof(self.types[array]),array,rank)
        struct.pack_into('<I',raw,15*16+12,0xffffffff)
        self.array_rows=self.buffer(bytes(raw))
        self.pool=(C.c_ubyte*48).in_dll(dll,S.POOL)
        C.memmove(C.addressof(self.pool),struct.pack('<II4QII',0x50524152,2,C.addressof(self.cell),
            C.addressof(self.jcls),C.addressof(self.array_rows),C.addressof(self.rmap),16,0),48)
        self.ctx.pc,self.ctx.method,self.ctx.depth=123,321,0
        self.ctx.opaque=0x1122334455667788  # deliberately inaccessible; must never be dereferenced

    def invoke(self, component=10, length=3, *, multi=None, leaf=False, pool=None, op=None):
        operation=int(multi is not None) if op is None else op
        second=length if multi is None else multi
        values=(Q*2)(0 if component is None else self.mirrors[component],second & ((1<<64)-1))
        if pool is not None or op is not None:
            return fn(self.dll,S.SERVICE,P,P,P,P,U)(C.byref(self.ctx),values,pool or C.addressof(self.pool),operation)
        symbol='boom_m'+str(50331+operation)+('_native' if leaf else '')
        return fn(self.dll,symbol,P,P,P)(C.byref(self.ctx),values)

    def dimensions(self, lengths):
        value=fn(self.rt,'boom_array_new',P,P,Q,U,P)(self.heap,len(lengths),10,C.byref(self.ctx))
        check(value and not self.ctx.kind,'real primitive int[] dimensions')
        for index, length in enumerate(lengths):
            check(fn(self.rt,'boom_array_store',Q,P,Q,Q,U,P)(value,index,length,10,C.byref(self.ctx))==0,
                  'real assembly dimensions store')
        return value

    def length(self, value):
        result=fn(self.rt,'boom_typed_array_length',Q,P,P,P)(value,C.addressof(self.rmap),C.byref(self.ctx))
        check(not self.ctx.kind,'real typed array inspection')
        return result

    def close(self):
        check(self.ctx.depth==0,'native entry balanced depth')
        check(fn(self.rt,'boom_trace_release',U,P)(C.addressof((C.c_ubyte*48).in_dll(self.dll,'boom_trace_pool')))==0,
              'native entry released shadow-frame lease/TLS')
        super().close()


def execute(runtime, dll, *, historical=False):
    f=Fixture(runtime,dll)
    cases=[]
    try:
        if historical:
            before=bytes(f.ctx)
            check(not f.invoke() and bytes(f.ctx)==before,'old source reproduces clean null with nonzero domain')
            f.ctx.opaque=0
            check(f.invoke() and not f.ctx.kind,'same old source allocates without domain')
            return [dict(case='old_source_clean_null_reproduced',verified=True)]
        def run(name, action, expected=0):
            f.ctx.kind=f.ctx.pending=0
            before=(f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque)
            result=action()
            check(f.ctx.kind==expected,'Context kind: '+name)
            check((f.ctx.pc,f.ctx.method,f.ctx.depth,f.ctx.opaque)==before,'opaque domain/origin/depth preserved: '+name)
            check(f.ctx.pending==0,'raw diagnostic did not invent Throwable: '+name)
            cases.append(dict(case=name,verified=True))
            return result
        for domain in (0,0x1122334455667788):
            f.ctx.opaque=domain
            for leaf in (False,True):
                for component in (0,10):
                    def allocate(component=component,leaf=leaf):
                        value=f.invoke(component,length=3,leaf=leaf)
                        check(value and f.length(value)==3,'actual reflected array '+repr((component,leaf,domain,value,bytes(f.ctx).hex())))
                        check(C.string_at(value,24 if component==10 else 12)==bytes(24 if component==10 else 12),'fresh array zero initialized')
                    run(f'array_domain{domain:x}_leaf{leaf}_component{component}',allocate)
        f.ctx.opaque=0x1122334455667788
        def nested():
            pool=C.addressof((C.c_ubyte*48).in_dll(dll,'boom_trace_pool'))
            row=C.addressof((C.c_ubyte*32).in_dll(dll,'boom_trace_method50331'))
            node=C.create_string_buffer(48)
            f.ctx.depth=1
            check(fn(runtime,'boom_trace_enter',U,P,P,P,P)(pool,node,row,C.byref(f.ctx))==0,'real parent shadow frame')
            try:
                value=f.invoke()
                check(value and f.length(value)==3 and f.ctx.depth==1,'real nested native frame')
            finally:
                check(fn(runtime,'boom_trace_leave',U,P,P,P)(pool,node,C.byref(f.ctx))==0,'real parent frame released')
                f.ctx.depth=0
        run('nested_native_with_exception_domain',nested)
        for leaf in (False,True):
            def multidimensional(leaf=leaf):
                dims=f.dimensions([2,3]);value=f.invoke(10,multi=dims,leaf=leaf)
                check(value and f.length(value)==2,'real outer multidimensional array')
                child=Q.from_address(value).value
                check(child and f.length(child)==3,'real recursively allocated child')
            run('multidimensional_leaf'+str(leaf),multidimensional)
        for name,action,kind in (
            ('negative',lambda:f.invoke(length=-1),2),
            ('null_Class',lambda:f.invoke(None),4),
            ('void',lambda:f.invoke(15),18),
            ('missing_array_metadata',lambda:f.invoke(2),20),
            ('invalid_operation',lambda:f.invoke(op=2),7)):
            check(not run(name,action,kind),'invalid input returns null: '+name)
        f.ctx.kind=f.ctx.pending=0
        saved=U.from_address(C.addressof(f.pool)+40).value
        f.put32(f.pool,40,17)
        check(not run('inconsistent_type_capacity',lambda:f.invoke(),7),'metadata guards retained')
        f.put32(f.pool,40,saved)
        for kind,pending in ((16,f.mirrors[10]),(7,0),(0,f.mirrors[10])):
            f.ctx.kind,f.ctx.pending=kind,pending
            before=bytes(f.ctx)
            check(not f.invoke() and bytes(f.ctx)==before,'incoming failure/pending preserved')
            cases.append(dict(case=f'incoming_kind{kind}_pending{bool(pending)}',verified=True))
        def worker(index):
            ctx=type(f.ctx)()
            ctx.pc,ctx.method,ctx.opaque=200+index,300+index,0x1122334400000000+index
            before=bytes(ctx)
            allocate=fn(dll,'boom_m50331',P,P,P)
            length=fn(runtime,'boom_typed_array_length',Q,P,P,P)
            for _ in range(64):
                argv=(Q*2)(f.mirrors[10],3)
                value=allocate(C.byref(ctx),argv)
                check(value and length(value,C.addressof(f.rmap),C.byref(ctx))==3,'concurrent real array')
                check(bytes(ctx)==before,'thread-local Context/domain/depth preserved')
            return 64
        with ThreadPoolExecutor(max_workers=4) as pool:
            check(sum(pool.map(worker,range(4)))==256,'four concurrent assembly callers')
        cases.append(dict(case='four_threads_distinct_domains_shared_heap_and_trace_pool',requests=256,verified=True))
        return cases
    finally:
        f.close()


def main(args):
    out=args.output.resolve()
    check(out.is_relative_to(ROOT/'.boom') and not out.exists(),'fresh ignored native test output')
    out.mkdir(parents=True)
    fixture=ROOT/'tests/fixtures/reflection_array_context.asm'
    kernel=ROOT/'native/providers/reflection_array_normal.asm.inc'
    direct=[Path(__file__),Path(B.__file__),Path(B.B.__file__),Path(S.__file__),
        ROOT/'scripts/verify-batch-frames.py',fixture,kernel,args.methods,args.native_before,args.kernel_before,
        args.runtime,args.runtime_library,TOOLS/'ml64.exe',TOOLS/'link.exe',SDK/'kernel32.lib']
    inputs=[artifact(path) for path in direct]
    rows=json.loads(args.methods.read_bytes())['native_methods']
    native=S.normal_frames(rows)
    old=args.native_before.read_text(encoding='utf8')
    # The checked old frame is exactly the fixed source plus the obsolete gates.
    for row in rows:
        symbol=row['symbol']
        guard=f' cmp QWORD PTR [rcx+24],0\n jne {symbol}_zero\n'
        check(old.count(guard)==1,'one historical domain guard per original native')
        old=old.replace(guard,'')
    check(old==native,'all other original facade source is unchanged')
    old_kernel=args.kernel_before.read_text(encoding='utf8')
    fixed_kernel=kernel.read_text(encoding='utf8')
    guard='    cmp QWORD PTR [rbx+24],0\n    jne rfa_new_zero\n'
    comment="; Context32+24 belongs to the caller's exception domain; preserve it opaquely.\n"
    check(old_kernel.count(guard)==1 and old_kernel.replace(guard,'')==fixed_kernel.replace(comment,''),
          'all other allocator source and metadata checks unchanged')
    source_sets=(('fixed',native,fixed_kernel),('old-facade',args.native_before.read_text(),fixed_kernel),
                 ('old-service',native,old_kernel))
    results=[]
    for label, facade, service in source_sets:
        folder=out/label;folder.mkdir()
        sources=(save(folder/'facade.asm',facade),save(folder/'service.asm',service+'\nEND\n'),artifact(fixture))
        objects=[]
        for index,source in enumerate(sources):
            obj=folder/(str(index)+'.obj')
            process=subprocess.run([str(TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),source['path']],
                stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
            (folder/(str(index)+'-ml.log')).write_bytes(process.stdout)
            check(process.returncode==0,'native fixture ML64 '+label);objects.append(artifact(obj))
        image=folder/'reflection-context.dll'
        exports=[row['symbol']+suffix for row in rows for suffix in ('','_native')]
        exports += [S.POOL,S.SERVICE,'boom_java_class_pool','boom_provider_access_pool','boom_class_protection_domain_pool','boom_trace_pool','boom_trace_method50331']
        command=[str(TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB',
            '/OUT:'+str(image),*[row['path'] for row in objects],str(args.runtime_library),str(SDK/'kernel32.lib'),
            *['/EXPORT:'+symbol for symbol in exports]]
        save(folder/'link-command.json',command)
        process=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60,
            creationflags=subprocess.CREATE_NO_WINDOW)
        (folder/'link.log').write_bytes(process.stdout)
        check(process.returncode==0,'native fixture LINK '+label)
        shutil.copyfile(args.runtime,folder/'boom-runtime.dll')
        with os.add_dll_directory(str(folder)):
            runtime=C.WinDLL(str(args.runtime.resolve()))
            cases=execute(runtime,C.WinDLL(str(image)),historical=label!='fixed')
        results.append(dict(variant=label,cases=cases,image=artifact(image),sources=sources,objects=objects))
    check(inputs==[artifact(path) for path in direct],'inputs before/after execution exact')
    ref=save(out/'verification.json',dict(verified=True,variants=results,inputs=inputs,
        inputs_before_after_equal=True,all_heaps_and_trace_pools_closed=True,
        original_Java_executed=False,full_game_ready=False))
    print(json.dumps(ref),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('runtime','runtime-library','methods','native-before','kernel-before','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
