"""Actual MASM PD bootstrap protocol fixtures; no original-Java PD construction.

Factories are test-only ASM callbacks. Objects use the actual assembly heap and
synthetic test TYPE/layout metadata; original access binding/type/quiescence
guards execute unchanged. The fixture never runs Minecraft, Java or SourceV.
"""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
U, Q, P = C.c_uint32, C.c_uint64, C.c_void_p

FACTORY = r'''option casemap:none
EXTERN boom_normal_protection_domains_initialize:PROC
.code
PUBLIC boom_pd_test_factory
boom_pd_test_factory PROC
 mov r9,rcx
 mov r10,rdx
 inc DWORD PTR [r10+12]
 mov rax,rsp
 and eax,15
 cmp eax,8
 je pd_test_stack_ok
 mov DWORD PTR [r10+36],1
pd_test_stack_ok:
 cmp DWORD PTR [r10+32],0
 je pd_test_no_check
 mov r11,QWORD PTR [r10+24]
 mov ecx,DWORD PTR [r11+116]
 mov r11,QWORD PTR [r11+128]
pd_test_no_publication:
 cmp DWORD PTR [r11],0
 je pd_test_next_state
 mov DWORD PTR [r10+40],1
pd_test_next_state:
 add r11,4
 dec ecx
 jnz pd_test_no_publication
pd_test_no_check:
 cmp DWORD PTR [r10+8],1
 jne pd_test_not_exception
 mov DWORD PTR [r9],16
 mov DWORD PTR [r9+4],777
 mov DWORD PTR [r9+8],888
 mov rax,QWORD PTR [r10+16]
 mov QWORD PTR [r9+16],rax
 xor eax,eax
 jmp pd_test_clobber
pd_test_not_exception:
 cmp DWORD PTR [r10+8],2
 jne pd_test_not_null
 xor eax,eax
 jmp pd_test_clobber
pd_test_not_null:
 cmp DWORD PTR [r10+8],3
 jne pd_test_clean
 mov DWORD PTR [r9+12],1
pd_test_clean:
 mov rax,QWORD PTR [r10]
pd_test_clobber:
 mov rcx,01122334455667788h
 mov rdx,02233445566778899h
 mov r8,033445566778899AAh
 mov r9,0445566778899AABBh
 mov r10,05566778899AABBCCh
 mov r11,066778899AABBCCDDh
 xorps xmm0,xmm0
 xorps xmm1,xmm1
 xorps xmm2,xmm2
 xorps xmm3,xmm3
 xorps xmm4,xmm4
 xorps xmm5,xmm5
 ret
boom_pd_test_factory ENDP

; Low DWORD is the engine result; high DWORD1 means a Win64 nonvolatile changed.
PUBLIC boom_pd_test_abi
boom_pd_test_abi PROC FRAME
 push rbx
 .pushreg rbx
 push rbp
 .pushreg rbp
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,72
 .allocstack 72
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 mov QWORD PTR [rsp+48],r8
 mov rbx,01122334455667788h
 mov rbp,02233445566778899h
 mov rsi,033445566778899AAh
 mov rdi,0445566778899AABBh
 mov r12,05566778899AABBCCh
 mov r13,066778899AABBCCDDh
 mov r14,0778899AABBCCDDEEh
 mov r15,08899AABBCCDDEEFFh
 mov rcx,QWORD PTR [rsp+32]
 mov rdx,QWORD PTR [rsp+40]
 mov r8,QWORD PTR [rsp+48]
 call boom_normal_protection_domains_initialize
 mov DWORD PTR [rsp+56],eax
 mov rax,01122334455667788h
 cmp rbx,rax
 jne pd_test_abi_bad
 mov rax,02233445566778899h
 cmp rbp,rax
 jne pd_test_abi_bad
 mov rax,033445566778899AAh
 cmp rsi,rax
 jne pd_test_abi_bad
 mov rax,0445566778899AABBh
 cmp rdi,rax
 jne pd_test_abi_bad
 mov rax,05566778899AABBCCh
 cmp r12,rax
 jne pd_test_abi_bad
 mov rax,066778899AABBCCDDh
 cmp r13,rax
 jne pd_test_abi_bad
 mov rax,0778899AABBCCDDEEh
 cmp r14,rax
 jne pd_test_abi_bad
 mov rax,08899AABBCCDDEEFFh
 cmp r15,rax
 jne pd_test_abi_bad
 mov eax,DWORD PTR [rsp+56]
 jmp pd_test_abi_done
pd_test_abi_bad:
 mov rax,0100000000h
 mov edx,DWORD PTR [rsp+56]
 or rax,rdx
pd_test_abi_done:
 add rsp,72
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbp
 pop rbx
 ret
boom_pd_test_abi ENDP
END
'''


class Context(C.Structure):
    _fields_ = [('kind', U), ('pc', U), ('method', U), ('depth', U), ('pending', Q), ('opaque', Q)]


class Domain(C.Structure):
    _fields_ = [('factory', P), ('argv', P), ('loader', U), ('source', U), ('reserved', Q)]


class Binding(C.Structure):
    _fields_ = [('class_id', U), ('domain', U)]


class Plan(C.Structure):
    _fields_ = [('magic', U), ('abi', U), ('bytes', U), ('row_bytes', U), ('domains', U), ('bindings', U),
                ('domain_rows', P), ('binding_rows', P), ('roots', P), ('access', P),
                ('root_cells', U), ('reserved', U), ('reserved64', Q), ('reserved72', Q)]


class Arguments(C.Structure):
    _fields_ = [('value', P), ('mode', U), ('calls', U), ('pending', P), ('access', P),
                ('check_early', U), ('bad_stack', U), ('early_publish', U), ('reserved', U)]


def check(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def write(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')


def function(lib, name, result, *arguments):
    value = getattr(lib, name)
    value.restype, value.argtypes = result, list(arguments)
    return value


class Fixture:
    def __init__(self, runtime, dll):
        self.runtime, self.dll = runtime, dll
        self.keep = []
        self.heap = function(runtime, 'boom_heap_create', P, Q)(2 * 1024 * 1024)
        check(self.heap, 'Actual assembly heap creation failed')
        self.ctx = Context()
        self.type_pd = self.buffer(struct.pack('<4I2Q2I', 0x54595045, 1, 1, 0, 0, 0, 0, 0))
        self.type_other = self.buffer(struct.pack('<4I2Q2I', 0x54595045, 1, 1, 0, 0, 0, 0, 0))
        self.layout_pd = self.buffer(struct.pack('<IIQII', 0x4f424a43, 2, 8, 0, 1))
        self.layout_other = self.buffer(struct.pack('<IIQII', 0x4f424a43, 2, 8, 0, 1))
        self.runtime_rows = self.buffer(struct.pack('<QQIIQII', C.addressof(self.layout_pd), C.addressof(self.type_pd), 0, 0, 8, 0, 0)
            + struct.pack('<QQIIQII', C.addressof(self.layout_other), C.addressof(self.type_other), 1, 0, 8, 0, 0))
        self.runtime_map = self.buffer(struct.pack('<4I2Q', 0x52545950, 1, 2, 2, C.addressof(self.runtime_rows), 0))
        new = function(runtime, 'boom_object_new', P, P, P, P)
        self.pd = [new(self.heap, C.addressof(self.layout_pd), C.byref(self.ctx)) for _ in range(3)]
        self.wrong = new(self.heap, C.addressof(self.layout_other), C.byref(self.ctx))
        check(all(self.pd) and self.wrong and self.ctx.kind == 0, 'Actual test object allocation failed')
        self.capacity = 16
        self.bound, self.class_roots = (U * self.capacity)(), (Q * self.capacity)()
        self.keep.extend([self.bound, self.class_roots])
        self.frame_row = self.buffer(struct.pack('<IIQIIQ', 0, 0, C.addressof(self.type_pd), 1, 0, 0))
        self.frames = self.buffer(struct.pack('<6I3Q', 0x5452504c, 3, 0, 0, 1, 0, C.addressof(self.frame_row), 0, 0))
        self.frame_open = False
        self.heap_cell = (Q * 1)(self.heap)
        self.keep.append(self.heap_cell)
        self.access = self.buffer(bytes(192))
        at = C.addressof(self.access)
        for offset, value in [(0, 0x50434341), (4, 2), (8, 4), (116, self.capacity), (144, 1)]:
            U.from_address(at + offset).value = value
        dummy = self.buffer(bytes(64))
        for offset in range(16, 96, 8):
            Q.from_address(at + offset).value = C.addressof(dummy)
        for offset, value in [(16, C.addressof(self.heap_cell)), (24, C.addressof(self.runtime_map)),
                (40, C.addressof(self.frames)), (80, C.addressof(self.type_pd)), (88, C.addressof(self.type_pd)),
                (120, C.addressof(self.class_roots)), (128, C.addressof(self.bound)),
                (136, C.addressof(self.frame_row)), (152, C.addressof(self.type_pd))]:
            Q.from_address(at + offset).value = value

    def buffer(self, raw):
        value = C.create_string_buffer(raw, len(raw))
        self.keep.append(value)
        return value

    def plan(self, values=None, modes=None, bindings=None, check_early=True):
        values = self.pd[:2] if values is None else values
        modes = [0] * len(values) if modes is None else modes
        rows = [(1, 0), (3, 1), (5, 0)] if bindings is None else bindings
        args = [Arguments(value, mode, 0, self.pd[2], C.addressof(self.access), int(check_early), 0, 0, 0)
                for value, mode in zip(values, modes)]
        factory = C.cast(self.dll.boom_pd_test_factory, P).value
        domains = (Domain * len(values))(*[Domain(factory, C.addressof(a), 2, i, 0) for i, a in enumerate(args)])
        bind = (Binding * len(rows))(*[Binding(*r) for r in rows])
        roots, status = (Q * len(values))(), (U * 12)()
        plan = Plan(0x4d4f4450, 1, 80, 32, len(values), len(rows), C.addressof(domains), C.addressof(bind),
                    C.addressof(roots), C.addressof(self.access), len(values), 0, 0, 0)
        self.keep.extend(args + [domains, bind, roots, status, plan])
        return plan, roots, status, args

    def run(self, plan, status, abi=False):
        name = 'boom_pd_test_abi' if abi else 'boom_normal_protection_domains_initialize'
        result = function(self.dll, name, Q if abi else U, P, P, P)(C.byref(self.ctx), C.byref(plan), C.addressof(status))
        check(not abi or result >> 32 == 0, 'Win64 nonvolatile register corruption')
        return result & 0xffffffff

    def enter_frame(self):
        self.node = self.buffer(bytes(48))
        code = function(self.runtime, 'boom_trace_enter', U, P, P, P, P)(C.addressof(self.frames), C.addressof(self.node),
                    C.addressof(self.frame_row), C.byref(self.ctx))
        check(code == 0, 'Actual shadow frame entry failed')
        self.frame_open = True

    def close(self):
        if self.frame_open:
            code = function(self.runtime, 'boom_trace_leave', U, P, P, P)(C.addressof(self.frames), C.addressof(self.node), C.byref(self.ctx))
            check(code == 0, 'Actual shadow frame exit failed')
        if U.from_address(C.addressof(self.frames) + 8).value:
            check(function(self.runtime, 'boom_trace_release', U, P)(C.addressof(self.frames)) == 0, 'Frame pool not quiescent')
        check(function(self.runtime, 'boom_heap_destroy', U, P)(self.heap) == 1, 'Actual assembly heap cleanup failed')


def cases(runtime, dll):
    rows = []

    def case(name, verify):
        fixture = Fixture(runtime, dll)
        try:
            details = verify(fixture)
            rows.append(dict(case=name, passed=True, **(details or {})))
        finally:
            fixture.close()

    def success(f):
        plan, roots, status, args = f.plan()
        check(f.run(plan, status, abi=True) == 0 and list(status)[2:8] == [0, 6, 0xffffffff, 0xffffffff, 2, 3], 'Complete status/counts differ')
        check(list(roots) == f.pd[:2] and [f.class_roots[i] for i in (1, 3, 5)] == [f.pd[0], f.pd[1], f.pd[0]], 'Multi-domain/shared mappings differ')
        check([f.bound[i] for i in (1, 3, 5)] == [1, 1, 1], 'A binding row was omitted')
        check(all(a.calls == 1 and not a.bad_stack and not a.early_publish for a in args), 'Callback ABI or publication order differs')
        second, roots2, status2, args2 = f.plan(check_early=False)
        check(f.run(second, status2) == 0 and status2[7] == 3 and list(roots2) == f.pd[:2], 'Original binding idempotence lost')
        return dict(domains=2, bindings=3, shared_class_rows=[1, 5], original_bind_idempotence=True, volatile_clobber=True)
    case('multi_domain_all_rows_shared_domain_volatile_and_nonvolatile_ABI_idempotence', success)

    def factory_error(f):
        plan, roots, status, args = f.plan(modes=[0, 1])
        f.ctx.opaque = 0x123456789abcdef0
        check(f.run(plan, status) == 31 and list(status)[3:8] == [3, 1, 0xffffffff, 1, 0], 'Factory error stage/counts differ')
        check(list(roots) == [f.pd[0], 0] and not any(f.bound), 'Failed construction published a class or discarded an earlier root')
        check((f.ctx.kind, f.ctx.pc, f.ctx.method, f.ctx.depth, f.ctx.pending, f.ctx.opaque) ==
              (16, 777, 888, 0, f.pd[2], 0x123456789abcdef0), 'Callback pending Context overwritten')
    case('constructor_exception_no_publication_prior_roots_retained', factory_error)

    def bind_failure(f):
        f.bound[3], f.class_roots[3] = 1, f.pd[2]
        plan, roots, status, args = f.plan(check_early=False)
        check(f.run(plan, status) == 87 and list(status)[3:11] == [5, 1, 1, 2, 1, 0, 87, 3], 'Partial binding failure/index/counts differ')
        check(list(roots) == f.pd[:2] and f.class_roots[1] == f.pd[0] and f.class_roots[3] == f.pd[2] and not f.bound[5], 'Partial publication was hidden or continued')
    case('later_original_bind_conflict_stops_and_counts_partial_publication', bind_failure)

    def pending(f):
        plan, roots, status, args = f.plan()
        f.ctx.kind, f.ctx.pc, f.ctx.method, f.ctx.depth, f.ctx.pending, f.ctx.opaque = 16, 31, 42, 3, f.pd[2], 0xfedcba9876543210
        before = bytes(f.ctx)
        check(f.run(plan, status) == 31 and bytes(f.ctx) == before and not any(roots) and not any(f.bound) and all(a.calls == 0 for a in args), 'Existing pending4Q not preserved')
    case('existing_pending_all_four_QWORDs_preserved', pending)

    def roots_busy(f):
        plan, roots, status, args = f.plan()
        roots[0] = f.pd[0]
        check(f.run(plan, status) == 170 and status[3] == 2 and status[4] == 0 and roots[0] == f.pd[0] and all(a.calls == 0 for a in args), 'Nonzero roots were reused or cleared')
    case('preexisting_registered_root_rejected_without_factory', roots_busy)

    def null_factory(f):
        plan, roots, status, args = f.plan(modes=[2, 0])
        check(f.run(plan, status) == 13 and status[3] == 3 and not any(roots) and not any(f.bound) and args[1].calls == 0, 'Null PD became a null-domain binding')
    case('null_factory_result_never_bound', null_factory)

    def wrong_type(f):
        plan, roots, status, args = f.plan(values=[f.wrong], bindings=[(1, 0)])
        check(f.run(plan, status) == 87 and status[3] == 5 and status[6] == 1 and status[7] == 0 and not any(f.bound), 'Original PD type check bypassed')
        check(roots[0] == f.wrong and f.ctx.kind == 0, 'Failed type check discarded root or changed caller Context')
    case('actual_binding_type_guard_preserved', wrong_type)

    def active(f):
        f.enter_frame()
        plan, roots, status, args = f.plan()
        check(f.run(plan, status) == 170 and status[3] == 5 and status[6] == 2 and status[7] == 0 and not any(f.bound), 'Original active-frame guard bypassed')
    case('actual_shadow_frame_lease_rejects_original_binding', active)

    def depth(f):
        plan, roots, status, args = f.plan(modes=[3, 0])
        check(f.run(plan, status) == 170 and status[3] == 4 and status[6] == 1 and status[7] == 0 and args[1].calls == 0, 'Callback depth leak was ignored')
        check(f.ctx.depth == 1 and roots[0] == f.pd[0], 'Depth/root overwritten on failed quiescence')
        f.ctx.depth = 0  # Fixture-only cleanup after observing the returned state.
    case('callback_nonzero_depth_not_published', depth)

    def order(f):
        plan, roots, status, args = f.plan(bindings=[(3, 0), (1, 1)])
        check(f.run(plan, status) == 87 and status[3] == 1 and status[5] == 1 and all(a.calls == 0 for a in args), 'Unsorted metadata reached a callback')
    case('strict_sorted_class_metadata_preflight', order)

    def alias(f):
        plan, roots, status, args = f.plan()
        plan.roots = C.addressof(status)
        before = bytes(status)
        check(f.run(plan, status) == 87 and bytes(status) == before and all(a.calls == 0 for a in args), 'Aliased output was written')
    case('status_root_alias_rejected_before_write', alias)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--runtime-library', type=Path, required=True)
    parser.add_argument('--runtime-dll', type=Path, required=True)
    args = parser.parse_args()
    check(os.name == 'nt', 'Actual AMD64 Windows native test required')
    output = args.output.resolve()
    check(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored project output required')
    check(C.sizeof(Plan) == 80 and C.sizeof(Domain) == 32 and C.sizeof(Binding) == 8 and C.sizeof(Context) == 32, 'ctypes fixture ABI differs')
    output.mkdir(parents=True, exist_ok=False)
    inputs = [artifact(p) for p in (Path(__file__), ROOT / 'native/providers/normal_protection_domains.asm.inc',
        ROOT / 'native/providers/normal_access.asm.inc', args.runtime_library, args.runtime_dll,
        TOOLS / 'ml64.exe', TOOLS / 'link.exe')]
    write(output / 'inputs-before.json', inputs)
    shutil.copyfile(ROOT / 'native/providers/normal_protection_domains.asm.inc', output / 'engine-fragment.inc')
    shutil.copyfile(ROOT / 'native/providers/normal_access.asm.inc', output / 'access-fragment.inc')
    started = time.monotonic()
    try:
        units = []
        for stem, source in [('engine', ROOT / 'native/providers/normal_protection_domains.asm.inc'),
                             ('access', ROOT / 'native/providers/normal_access.asm.inc')]:
            assembly = output / (stem + '.asm')
            assembly.write_text('option casemap:none\nINCLUDE ' + str(source) + '\nEND\n', encoding='utf-8', newline='\n')
            units.append((assembly, output / (stem + '.obj')))
        factory = output / 'fixture.asm'
        factory.write_text(FACTORY, encoding='utf-8', newline='\n')
        units.append((factory, output / 'fixture.obj'))
        for assembly, obj in units:
            command = [str(TOOLS / 'ml64.exe'), '/nologo', '/c', '/Fo' + str(obj), str(assembly)]
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
            (output / (assembly.stem + '-assembler.log')).write_bytes(result.stdout)
            check(result.returncode == 0, 'Actual ML64 failed: ' + assembly.name)
        dll = output / 'protection-domain-fixture.dll'
        command = [str(TOOLS / 'link.exe'), '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO',
            '/OUT:' + str(dll), *[str(obj) for _, obj in units], str(args.runtime_library),
            *['/EXPORT:' + n for n in ('boom_normal_protection_domains_initialize', 'boom_pd_test_factory', 'boom_pd_test_abi', 'boom_provider_access_bind_domain')]]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
        (output / 'link.log').write_bytes(result.stdout)
        check(result.returncode == 0, 'Actual fixture DLL link failed')
        runtime_path = output / 'boom-runtime.dll'
        shutil.copyfile(args.runtime_dll, runtime_path)
        with os.add_dll_directory(str(output)):
            runtime = C.WinDLL(str(runtime_path))
            native = C.WinDLL(str(dll))
            results = cases(runtime, native)
        check(all(artifact(r['path']) == r for r in inputs), 'Source/tool/runtime input changed during fixture')
        write(output / 'cases.json', results)
        write(output / 'verification.json', dict(verified=True, inputs=inputs,
            actual_ML64_objects=[artifact(obj) for _, obj in units], actual_DLL=artifact(dll),
            cases=artifact(output / 'cases.json'), case_count=len(results),
            bootstrap_protocol_only=True, original_access_binding_ASM_unchanged=True,
            factory_callbacks_are_test_only_ASM=True, original_Java_PD_construction_executed=False,
            actual_game_or_complete_PD_Java_chain_executed=False,
            SourceV_production_registration_or_Main_executed=False, elapsed_seconds=time.monotonic() - started))
        print(json.dumps(dict(verified=True, case_count=len(results), verification=artifact(output / 'verification.json'))))
    except BaseException as error:
        write(output / 'first-failure.json', dict(error=repr(error), elapsed_seconds=time.monotonic() - started,
            original_Java_PD_construction_executed=False))
        raise


if __name__ == '__main__':
    main()
