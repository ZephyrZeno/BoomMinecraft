"""Execute the MASM reader with real heap/RTYP and test-only ASM box callbacks.

Synthetic type metadata and opaque callback results test the native protocol;
original Java valueOf, native frames and game execution are separate checks.
"""
import argparse
import ctypes as C
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
P, Q, U = C.c_void_p, C.c_uint64, C.c_uint32


class Context(C.Structure):
    _fields_ = [('kind', U), ('pc', U), ('method', U), ('depth', U), ('pending', Q), ('opaque', Q)]


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def check(value, reason):
    if not value:
        raise AssertionError(reason)


def fn(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype, function.argtypes = result, arguments
    return function


def build(out, runtime, methods):
    commands = []
    def run(name, argv):
        with (out/(name+'.log')).open('xb') as log:
            result = subprocess.run(list(map(str, argv)), cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=60)
        check(result.returncode == 0, name)
        commands.append(dict(argv=list(map(str, argv)), exit_code=result.returncode, log=artifact(out/(name+'.log')), CreateNoWindow=True))
    definition = out/'runtime.def'
    definition.write_text('LIBRARY boom-runtime.dll\nEXPORTS\nboom_heap_contains\nboom_runtime_row\nboom_class_ensure32\nboom_trace_enter\nboom_trace_leave\n', encoding='ascii')
    run('import-library', [TOOLS/'lib.exe', '/nologo', '/machine:x64', '/def:'+str(definition), '/out:'+str(out/'runtime.lib')])
    objects = []
    spec=importlib.util.spec_from_file_location('read_native_source',ROOT/'scripts/reflection-array-read-source.py')
    api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api)
    rows=json.loads(methods.read_bytes())['native_methods']
    check([row['method']for row in rows]==[50312,50313] and all(row['class_id']==5203 for row in rows),'fixture uses the qualified original Array IDs')
    frames=out/'native-frames.asm';frames.write_text(api.normal_frames(rows),encoding='utf8',newline='\n')
    for name, source in [('reader', ROOT/'native/providers/reflection_array_read.asm.inc'),
                         ('fixture', ROOT/'tests/fixtures/reflection_array_read.asm'),
                         ('frame-data',ROOT/'tests/fixtures/reflection_array_read_frames.asm'),('frames',frames)]:
        target = out/(name+'.obj')
        run(name, [TOOLS/'ml64.exe', '/nologo', '/c', '/Fo'+str(target), source])
        objects.append(target)
    dll = out/'reader.dll'
    exports = ['boom_provider_reflection_array_read', 'fixture_box_entries', 'fixture_last_bits',
               'fixture_last_kind', 'fixture_box_calls', 'fixture_box_mode', 'fixture_box_token',
               'boom_m50312','boom_m50313','boom_m50312_native','boom_m50313_native',
               'boom_provider_reflection_array_read_pool','boom_trace_pool']
    run('link', [TOOLS/'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib',
                '/out:'+str(dll), *objects, out/'runtime.lib', *['/export:'+name for name in exports]])
    return dll, commands


class Fixture:
    def __init__(self, runtime, dll):
        self.runtime, self.dll, self.keep = runtime, dll, []
        self.ctx = Context(0, 71, 83, 2, 0, 0xfedcba9876543210)
        self.heap = fn(runtime, 'boom_heap_create', P, Q)(1 << 20)
        check(self.heap, 'real heap')
        self.cell = (Q*1)(self.heap)
        self.types = [C.create_string_buffer(40) for _ in range(19)]
        for i, descriptor in enumerate(self.types):
            kind = 0 if i < 8 else 1 if i == 8 else 3
            component = i-9 if 9 <= i <= 16 else 8 if i == 17 else 17 if i == 18 else None
            C.memmove(descriptor, struct.pack('<4I2Q2I', 0x54595045, 1, kind, i if i < 8 else 0,
                C.addressof(self.types[component]) if component is not None else 0, 0, 0, 0), 40)
        self.layout = self.buffer(struct.pack('<IIQII', 0x4f424a43, 2, 8, 0, 1))
        self.object = fn(runtime, 'boom_object_new', P, P, P, P)(self.heap, C.addressof(self.layout), C.byref(self.ctx))
        check(self.object and not self.ctx.kind, 'real ordinary object')
        tags = [260, 264, 261, 265, 266, 267, 262, 263]
        shifts = [0, 0, 1, 1, 2, 3, 2, 3]
        rows = struct.pack('<QQIIQII', C.addressof(self.layout), C.addressof(self.types[8]), 8, 0, 8, 0, 0)
        rows += b''.join(struct.pack('<QQIIQII', tag, C.addressof(self.types[9+i]), 9+i, 1, 0, 0, shifts[i]) for i, tag in enumerate(tags))
        rows += b''.join(struct.pack('<QQIIQII', C.addressof(self.types[i]), C.addressof(self.types[i]), i, 2, 0, 0, 3) for i in (17, 18))
        self.rows = self.buffer(rows)
        self.index=(Q*64)()
        self.map = self.buffer(struct.pack('<4I3Q2I', 0x52545950, 2, 11, 19, C.addressof(self.rows), 0, C.addressof(self.index), 63, 0))
        before=bytes(self.ctx)
        check(fn(runtime,'boom_runtime_index_prepare',U,P,P)(C.addressof(self.map),C.byref(self.ctx))==0 and bytes(self.ctx)==before,'real RTYP2 index preparation')
        entries = (Q*8).in_dll(dll, 'fixture_box_entries')
        self.pool = self.buffer(struct.pack('<II3QIIQ', 0x52524152, 1, C.addressof(self.cell), C.addressof(self.map), C.addressof(entries), 8, 0, 0))
        self.allocate = fn(runtime, 'boom_heap_alloc', P, P, Q, U, Q)
        self.invoke = fn(dll, 'boom_provider_reflection_array_read', Q, P, P, P, U)
        self.bits = Q.in_dll(dll, 'fixture_last_bits')
        self.kind = U.in_dll(dll, 'fixture_last_kind')
        self.calls = U.in_dll(dll, 'fixture_box_calls')
        self.mode = U.in_dll(dll, 'fixture_box_mode')
        self.token = C.addressof(Q.in_dll(dll, 'fixture_box_token'))
        self.normal_pool=(C.c_ubyte*48).in_dll(dll,'boom_provider_reflection_array_read_pool')
        C.memmove(C.addressof(self.normal_pool),C.addressof(self.pool),48)
        self.trace_pool=C.addressof((C.c_ubyte*48).in_dll(dll,'boom_trace_pool'))

    def buffer(self, data):
        value = C.create_string_buffer(data)
        self.keep.append(value)
        return value

    def array(self, ident, payload, count=0):
        tag = [260,264,261,265,266,267,262,263][ident] if ident < 8 else C.addressof(self.types[ident])
        result = self.allocate(self.heap, len(payload), count, tag)
        check(result, 'real heap array')
        if payload:
            C.memmove(result, payload, len(payload))
        return result

    def call(self, array, operation, index=0, expected=0):
        self.ctx.kind = self.ctx.pending = 0
        before = (self.ctx.pc, self.ctx.method, self.ctx.depth, self.ctx.opaque)
        argv = (Q*2)(array or 0, index & ((1 << 64)-1))
        result = self.invoke(C.byref(self.ctx), argv, C.addressof(self.pool), operation)
        check(self.ctx.kind == expected, 'Context kind '+str((operation,index,self.ctx.kind,expected)))
        check((self.ctx.pc,self.ctx.method,self.ctx.depth,self.ctx.opaque) == before, 'caller origin and exception domain preserved')
        return result


def execute(runtime, dll):
    f = Fixture(runtime, dll)
    cases = []
    def passed(name): cases.append(dict(case=name,verified=True))
    try:
        # Includes signed extrema, unsigned char, NaN payloads and signed zero bits.
        formats = ['B','b','H','h','i','q','I','Q']
        values = [1,-128,65535,-32768,-2147483648,-9223372036854775808,0x7fc12345,0x8000000000000000]
        expected = [1,0xffffff80,65535,0xffff8000,0x80000000,0x8000000000000000,0x7fc12345,0x8000000000000000]
        for kind,(format_,value,bits) in enumerate(zip(formats,values,expected)):
            array = f.array(kind, struct.pack('<'+format_,value)*2)
            check(f.call(array,0)==2, 'primitive length')
            calls = f.calls.value
            check(f.call(array,1,1)==f.token and f.bits.value==bits and f.kind.value==kind and f.calls.value==calls+1, 'exact primitive boxing callback bits')
            check(not f.call(array,1,-1,2) and not f.call(array,1,2,2), 'primitive bounds')
            passed('primitive_'+str(kind)+'_length_bits_and_bounds')
        array = f.array(17, struct.pack('<2Q',f.object,0), 2)
        calls = f.calls.value
        check(f.call(array,0)==2 and f.call(array,1)==f.object and f.call(array,1,1)==0 and f.calls.value==calls, 'reference identity/null without boxing')
        passed('reference_identity_null_and_length')
        nested = f.array(18, struct.pack('<Q',array), 1)
        check(f.call(nested,1)==array and f.call(nested,0)==1, 'multidimensional reference identity')
        passed('multidimensional_reference')
        empty = f.array(17,b'',0)
        check(f.call(empty,0)==0 and not f.call(empty,1,0,2), 'empty array')
        passed('empty_array')
        for op in (0,1):
            check(not f.call(0,op,expected=4) and not f.call(f.object,op,expected=18), 'null and nonarray')
        passed('null_and_not_array')
        primitive = f.array(4,struct.pack('<i',-1))
        legacy=f.buffer(struct.pack('<4I2Q',0x52545950,1,11,19,C.addressof(f.rows),0))
        map_pointer=Q.from_address(C.addressof(f.pool)+16);indexed_map=map_pointer.value
        map_pointer.value=C.addressof(legacy)
        check(f.call(primitive,0)==1 and f.call(primitive,1)==f.token and f.bits.value==0xffffffff,'legacy RTYP1 path')
        map_pointer.value=indexed_map
        passed('legacy_RTYP1_and_current_indexed_RTYP2')
        for kind,pending in ((7,0),(16,f.object),(0,f.object)):
            f.ctx.kind,f.ctx.pending=kind,pending
            before=bytes(f.ctx);argv=(Q*2)(primitive,0)
            check(f.invoke(C.byref(f.ctx),argv,C.addressof(f.pool),1)==0 and bytes(f.ctx)==before,'incoming Context exact')
        passed('incoming_failures_and_pending_preserved')
        for mode,kind in ((1,16),(2,0),(3,7)):
            f.mode.value=mode
            check(f.call(primitive,1,expected=kind)==0,'callback failure returns null')
            check(f.ctx.pending==(f.token if mode in(1,2) else 0),'callback pending propagated')
        f.mode.value=0
        passed('callback_failure_pending_and_illegal_clean_null')
        entries=Q.from_address(C.addressof(f.pool)+24);saved=entries.value;entries.value=0
        check(not f.call(primitive,1,expected=20),'missing box provider')
        entries.value=saved
        check(not f.call(array,2,expected=7),'invalid operation')
        passed('missing_provider_and_invalid_operation')
        f.ctx.kind=f.ctx.pending=0;f.ctx.depth=0
        for suffix in ('','_native'):
            for operation in (0,1):
                call=fn(dll,'boom_m'+str(50312+operation)+suffix,Q,P,P)
                before=bytes(f.ctx);argv=(Q*2)(array,0)
                result=call(C.byref(f.ctx),argv)
                check(result==(2 if operation==0 else f.object) and bytes(f.ctx)==before,'real native frame and leaf result')
            # Primitive path observes the original normal valueOf call ABI,
            # while its test callback remains explicitly opaque.
            argv=(Q*2)(primitive,0)
            check(fn(dll,'boom_m50313'+suffix,Q,P,P)(C.byref(f.ctx),argv)==f.token and bytes(f.ctx)==before,'native get invokes box callback')
        passed('normal_native_frames_and_leaves_with_opaque_exception_domain')
        for operation in (0,1):
            normal=fn(dll,'boom_m'+str(50312+operation),Q,P,P)
            for kind,pending in ((7,0),(0,f.object)):
                f.ctx.kind,f.ctx.pending=kind,pending;before=bytes(f.ctx);argv=(Q*2)(array,0)
                check(normal(C.byref(f.ctx),argv)==0 and bytes(f.ctx)==before,'native frame preserves incoming failure/pending')
            f.ctx.kind=f.ctx.pending=0;f.ctx.depth=128;argv=(Q*2)(array,0)
            check(normal(C.byref(f.ctx),argv)==0 and f.ctx.kind==10 and f.ctx.depth==128,'native frame depth limit')
            f.ctx.depth=0
        f.ctx.kind=f.ctx.pending=0
        passed('normal_native_frame_pending_guards_and_depth_limit')
        def worker(index):
            ctx=Context(0,100+index,200+index,0,0,0xfe00000000000000+index)
            before=bytes(ctx);length=fn(dll,'boom_m50312',Q,P,P);get=fn(dll,'boom_m50313',Q,P,P)
            argv=(Q*2)(array,0)
            for _ in range(64):
                observed_length=length(C.byref(ctx),argv)
                observed_element=get(C.byref(ctx),argv)
                check(observed_length==2 and observed_element==f.object and bytes(ctx)==before,
                    'concurrent distinct native Context '+repr(dict(worker=index,length=observed_length,
                    element=observed_element,expected=f.object,Context=bytes(ctx).hex(),before=before.hex())))
            return 64
        with ThreadPoolExecutor(max_workers=4)as pool:
            check(sum(pool.map(worker,range(4)))==256,'four native-frame callers')
        passed('four_threads_distinct_contexts_shared_readonly_arrays_and_trace_pool')
        return cases
    finally:
        # release closes the whole shared pool; it is a quiescent final action,
        # not per-worker TLS cleanup while other callers may still enter.
        check(fn(runtime,'boom_trace_release',U,P)(f.trace_pool)==0,'quiescent final trace-pool release')
        fn(runtime,'boom_heap_destroy',U,P)(f.heap)


def main(args):
    out=args.output.resolve()
    check(out.is_relative_to(ROOT/'.boom') and not out.exists(),'fresh ignored test directory')
    out.mkdir(parents=True)
    runtime_ref=artifact(args.runtime)
    dll,commands=build(out,args.runtime,args.methods)
    runtime=C.WinDLL(str(args.runtime.resolve()))
    candidate=C.WinDLL(str(dll))
    cases=execute(runtime,candidate)
    check(artifact(args.runtime)==runtime_ref,'runtime input unchanged')
    result=dict(verified=True,cases=cases,case_count=len(cases),build_commands=commands,
        runtime=runtime_ref,DLL=artifact(dll),
        inputs=[artifact(__file__),artifact(ROOT/'native/providers/reflection_array_read.asm.inc'),artifact(ROOT/'tests/fixtures/reflection_array_read.asm'),artifact(ROOT/'tests/fixtures/reflection_array_read_frames.asm'),artifact(ROOT/'scripts/reflection-array-read-source.py'),artifact(ROOT/'scripts/verify-batch-frames.py'),artifact(args.methods)],
        actual_heap_and_runtime_type_lookup=True,test_only_ASM_box_callbacks=True,
        original_Java_boxing_executed=False,original_native_frames_executed=True,
        declaring_Class_initializer_executed=False,
        runtime_graph_changed=False,full_game_ready=False)
    with(out/'verification.json').open('x',encoding='utf8')as stream:
        json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(verified=True,verification=artifact(out/'verification.json'),cases=len(cases))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--methods',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    main(parser.parse_args())
