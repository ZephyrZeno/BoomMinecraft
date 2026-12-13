"""Exercise static CAS dispatch on the assembly heap with a controlled ASM callback.

The fixture uses an independent static cell and constructor to isolate the adapter.
Original Java Code, Unsafe and the application entry are checked separately.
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
S=load('reference_cas_source',ROOT/'scripts/varhandle-static-reference-cas-assembly.py')
check,fn,artifact,save=A.check,A.fn,A.artifact,A.save
SERVICE = S.SERVICE


class Fixture(A.Fixture):
    def __init__(self, rt, dll):
        super().__init__(rt, dll)
        self.invoke = fn(dll, SERVICE, Q, P, P, P)
        self.target = Q.in_dll(dll, 'fixture_static_cell')
        self.calls = Q.in_dll(dll, 'fixture_static_calls')

        def address(name):
            return C.cast(getattr(dll, name), P).value

        wmt = (C.c_ubyte * 64).in_dll(dll, 'fixture_wmt_class')
        record = struct.pack(
            '<8I11Q4I3Q', S.MAGIC, 1, 160, 3, 13, 3, 2, 1,
            C.addressof(self.cell), C.addressof(self.rmap), C.addressof(self.jcls), C.addressof(self.layouts['vh']),
            address('fixture_exact_address'), address('fixture_field_address'), address('fixture_static_cas'),
            C.addressof(wmt), C.addressof(self.layouts['wmt']), address('fixture_wmt_constructor'),
            C.addressof(self.types[12]), 10, 183, 182, 1, 0, 0, 0)
        C.memmove(C.addressof(self.pool), record, len(record))

    def cas(self, handle=None, expected=0, replacement=None, ctx=None):
        args = (Q * 3)(self.handle if handle is None else handle, expected,
                       self.value if replacement is None else replacement)
        return self.invoke(C.byref(self.ctx if ctx is None else ctx), args, C.addressof(self.pool))


def cases(f):
    records = []

    def case(name, result=0, kind=0, calls=0, **args):
        ctx = f.ctx
        ctx.kind = ctx.pending = 0
        ctx.pc, ctx.method, ctx.depth = 123, 321, 3
        before, count, cell = bytes(ctx), f.calls.value, f.target.value
        check(f.cas(**args) == result and ctx.kind == kind, name + ' outcome')
        check(f.calls.value == count + calls, name + ' callback count')
        if not kind:
            check(bytes(ctx) == before, name + ' caller state')
        if not result:
            check(cell == f.target.value, name + ' unchanged static cell')
        records.append(dict(case=name, kind=kind, verified=True))

    case('adapt_literal_null', 1, calls=1)
    check(f.target.value == f.value, 'actual reference stored')
    case('different_current_value', calls=1, replacement=f.other_value)
    f.target.value = 0
    case('publish_null', 1, calls=1, replacement=0)
    check(f.target.value == 0, 'null replacement retained')
    f.prepare(f.handle, True)
    case('exact_void_mismatch', kind=16)
    check(f.ctx.pending and (f.ctx.pc, f.ctx.method, f.ctx.depth) == (123, 321, 3), 'real pending throwable')
    f.put32(f.pool, 20, 2)
    case('exact_type_match', 1, calls=1)
    f.put32(f.pool, 24, 3)
    case('exact_replacement_mismatch', kind=16)
    check(f.ctx.pending, 'replacement type mismatch throwable')
    f.ctx.kind = f.ctx.pending = 0
    f.prepare(f.handle, False)
    f.put32(f.pool, 20, 3)
    case('unqualified_adaptation', kind=20)
    f.put32(f.pool, 24, 2)
    case('null_handle', kind=4, handle=0)
    case('read_only', kind=20, handle=f.readonly)
    case('other_family', kind=20, handle=f.bean)
    case('expected_must_be_null', kind=7, expected=f.value)
    failure = U.in_dll(f.dll, 'fixture_callback_kind')
    failure.value = 20
    case('callback_failure', kind=20, calls=1)
    failure.value = 0

    for kind, pending in [(7, 0), (16, f.value), (0, f.value)]:
        f.ctx.kind, f.ctx.pending = kind, pending
        before, count = bytes(f.ctx), f.calls.value
        check(f.cas() == 0 and bytes(f.ctx) == before and f.calls.value == count, 'incoming state retained')
        records.append(dict(case=f'incoming_kind{kind}_pending{bool(pending)}', verified=True))
    f.ctx.kind = f.ctx.pending = 0

    def malformed(offset, value, scalar):
        field = scalar.from_address(C.addressof(f.pool) + offset)
        old = field.value
        field.value = value
        try:
            case(f'bad_record_{offset}_{value}', kind=7)
        finally:
            field.value = old

    for offset, value in [(0, 0), (4, 2), (8, 159), (12, 2), (16, 16), (20, 16), (24, 16),
                          (28, 0), (120, 16), (124, 0), (124, 65536), (128, 185), (132, 0)]:
        malformed(offset, value, U)
    for offset in range(32, 120, 8):
        malformed(offset, 0, Q)
    for offset in range(136, 160, 8):
        malformed(offset, 1, Q)
    f.ctx.kind = f.ctx.pending = 0
    f.put64(f.pool, 56, C.addressof(f.layouts['readonly']))
    count = f.calls.value
    check(f.cas() == 0 and f.ctx.kind and f.calls.value == count, 'different layout rejected')
    records.append(dict(case='wrong_layout', kind=f.ctx.kind, verified=True))
    f.put64(f.pool, 56, C.addressof(f.layouts['vh']))
    f.ctx.kind = f.ctx.pending = 0

    # Each worker proposes a distinct live reference. Read the winning cell
    # before the next reset, after every contender has left the callback.
    values = [f.new(f.layouts['value']) for _ in range(8)]
    barrier = threading.Barrier(len(values), timeout=30)
    published = []
    initial = f.calls.value

    def worker(index):
        ctx = type(f.ctx)()
        ctx.pc, ctx.method, ctx.depth, ctx.opaque = 200 + index, 300 + index, 4, 1 + index
        before, answers = bytes(ctx), []
        for _ in range(80):
            if index == 0:
                f.target.value = 0
            barrier.wait()
            result = f.cas(replacement=values[index], ctx=ctx)
            check(result in (0, 1) and bytes(ctx) == before, 'parallel caller state')
            answers.append(result)
            barrier.wait()
            if index == 0:
                published.append(values.index(f.target.value))
        return dict(thread=threading.get_native_id(), answers=answers)

    with ThreadPoolExecutor(max_workers=len(values)) as pool:
        workers = list(pool.map(worker, range(len(values))))
    check(len({w['thread'] for w in workers}) == 8 and f.calls.value - initial == 640, 'parallel calls')
    for index, winner in enumerate(published):
        check([i for i, w in enumerate(workers) if w['answers'][index]] == [winner], 'exactly one correct winner')
    records.append(dict(case='shared_static_cell', calls=640, workers=workers, winners=published, verified=True))
    return records


def main(args):
    out=args.output.resolve();check(out.is_relative_to(ROOT/'.boom')and not out.exists(),'fresh ignored native output');out.mkdir(parents=True)
    fixtures=[ROOT/'tests/fixtures/varhandle_reference_access.asm',ROOT/'tests/fixtures/varhandle_static_reference_cas.asm']
    paths=[Path(__file__),Path(A.__file__),Path(A.B.__file__),Path(A.B.B.__file__),Path(S.__file__),S.FRAGMENT,*fixtures,args.runtime,args.runtime_library,A.TOOLS/'ml64.exe',A.TOOLS/'link.exe',A.SDK/'kernel32.lib']
    inputs=[artifact(path)for path in paths]
    source=S.service_source()
    sources=[save(out/'runtime.asm',source),*[artifact(p)for p in fixtures]];objects=[]
    for index,row in enumerate(sources):
        obj=out/(str(index)+'.obj');r=subprocess.run([str(A.TOOLS/'ml64.exe'),'/nologo','/c','/Fo'+str(obj),row['path']],capture_output=True,timeout=60,creationflags=subprocess.CREATE_NO_WINDOW)
        (out/(str(index)+'-ml.log')).write_bytes(r.stdout+r.stderr);check(r.returncode==0,'fixture ML64');objects.append(artifact(obj))
    exports=[SERVICE,'boom_java_class_pool','boom_provider_access_pool','boom_class_protection_domain_pool','fixture_access_pool','fixture_wmt_class','fixture_vh_layout','fixture_readonly_layout','fixture_bean_layout','fixture_value_layout','fixture_wmt_layout','fixture_exact_address','fixture_receiver_address','fixture_field_address','fixture_wmt_constructor','fixture_prepare_handle','fixture_callback_kind','fixture_get','fixture_set','fixture_set_volatile','fixture_static_cell','fixture_static_calls','fixture_static_cas']
    image=out/'static-cas.dll';command=[str(A.TOOLS/'link.exe'),'/NOLOGO','/DLL','/NOENTRY','/MACHINE:X64','/NODEFAULTLIB','/OUT:'+str(image),*[r['path']for r in objects],str(args.runtime_library),str(A.SDK/'kernel32.lib'),*['/EXPORT:'+name for name in exports]]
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
