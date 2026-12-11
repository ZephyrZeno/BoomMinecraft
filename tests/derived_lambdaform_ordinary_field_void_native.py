"""Execute the original emitted field LF with controlled ASM ABI peers.

Checks complete 64-bit offset transport, static-cell loads, ordinary-call
argument order, ClassData publication, pending barriers and first-failure
cleanup. Peers are not evidence of original MethodHandle/Unsafe execution,
managed allocation, collector integration, full-game startup or performance.
"""
from pathlib import Path
import argparse
import ctypes as T
import importlib.util
import json
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ordinary_field_native_peers', ROOT / 'tests/derived_lambdaform_leaf_native.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)
U64, Context, artifact, TOOL = L.U64, L.Context, L.artifact, L.TOOL
CUSTOM = ['boom_m45864', 'boom_m45865', 'boom_m45869', 'boom_derived_virtual_12149_113187']


def peers(imports, slots):
    text, ids, names = L.peers([n for n in imports if n not in CUSTOM], slots)
    controls = ['offset', 'returned', 'handle_argument', 'base_argument', 'native_receiver',
                'native_base', 'native_offset', 'cast_handle', 'cast_value', 'native_calls', 'native_value']
    data = '.data\n' + ''.join(f'PUBLIC test_{n}\ntest_{n} QWORD 0\n' for n in controls)
    for ordinal, name in enumerate(CUSTOM, len(ids) + 1):
        ids[name] = ordinal
        result = {
            'boom_m45864': ' mov rax,QWORD PTR [r10]\n mov QWORD PTR [test_handle_argument],rax\n mov rax,QWORD PTR [test_offset]\n',
            'boom_m45865': ' mov rax,QWORD PTR [r10]\n mov QWORD PTR [test_base_argument],rax\n',
            'boom_m45869': ' mov rax,QWORD PTR [r10]\n mov QWORD PTR [test_cast_handle],rax\n mov rax,QWORD PTR [r10+8]\n mov QWORD PTR [test_cast_value],rax\n',
            'boom_derived_virtual_12149_113187': ' inc QWORD PTR [test_native_calls]\n mov rax,QWORD PTR [r10]\n mov QWORD PTR [test_native_receiver],rax\n mov rax,QWORD PTR [r10+8]\n mov QWORD PTR [test_native_base],rax\n mov rax,QWORD PTR [r10+16]\n mov QWORD PTR [test_native_offset],rax\n mov rax,QWORD PTR [r10+24]\n mov QWORD PTR [test_native_value],rax\n mov rax,QWORD PTR [test_returned]\n',
        }[name]
        data += f'''.code
PUBLIC {name}
{name} PROC FRAME
 sub rsp,56
 .allocstack 56
 .endprolog
 mov QWORD PTR [rsp+32],rcx
 mov QWORD PTR [rsp+40],rdx
 xor r8d,r8d
 mov r9d,{ordinal}
 call test_event
 test eax,eax
 jnz {name}_done
 mov r10,QWORD PTR [rsp+40]
{result}{name}_done:
 add rsp,56
 ret
{name} ENDP
'''
    assert text.endswith('END\n')
    return text[:-4] + data + 'END\n', ids, names + controls


def run(args):
    inputs = []

    def pin(ref):
        assert artifact(ref['path']) == ref, ref['path']
        if ref not in inputs:
            inputs.append(ref)
        return Path(ref['path'])

    nsref, mref = artifact(args.namespace), artifact(args.compiled)
    ns, machine = [json.loads(pin(r).read_bytes()) for r in (nsref, mref)]
    assert machine['verified'] and machine['namespace'] == nsref and machine['complete_COFF_equal']
    code, support, dispatcher = machine['units']
    assert dispatcher['role'] == 'derived-ordinary-field-native-dispatch-template' + str(ns['slots'][0]['template_index'])
    for unit in (code, support):
        for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            pin(unit[key])
    for path in (__file__, L.__file__, TOOL / 'ml64.exe', TOOL / 'link.exe'):
        pin(artifact(path))
    imports = sorted(set(code['imports'] + support['imports']) - set(code['exports'] + support['exports']))
    text, ids, names = peers(imports, ns['slots'])
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    asm, obj, dllpath = out / 'controlled.asm', out / 'controlled.obj', out / 'controlled.dll'
    asm.write_text(text, encoding='ascii')
    exports = code['exports'] + support['exports'] + ['test_' + n for n in names] + ['test_events', 'boom_s4971_0']
    commands = []
    for label, argv in [
        ('assemble', [str(TOOL / 'ml64.exe'), '/nologo', '/c', '/Fo' + str(obj), str(asm)]),
        ('link', [str(TOOL / 'link.exe'), '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
                  '/OUT:' + str(dllpath), str(obj), str(pin(code['object'])), str(pin(support['object']))] + ['/EXPORT:' + n for n in exports]),
    ]:
        with (out / (label + '.log')).open('xb') as log:
            result = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode == 0, (label, (out / (label + '.log')).read_text(errors='replace'))
        commands.append(dict(argv=argv, exit_code=0, CreateNoWindow=True))
    dll = T.WinDLL(str(dllpath))
    g = {n: U64.in_dll(dll, 'test_' + n) for n in names}
    objects = [(U64 * 8)(*range(i, i + 8)) for i in range(1, 7)]
    handle, base, unsafe, returned, data, mirror = map(T.addressof, objects)
    static = U64.in_dll(dll, 'boom_s4971_0')
    argv = (U64 * 3)(handle, base, returned)
    cases = []

    def context():
        return Context(0, 0x1234, 0x5678, 3, 0, 0xABCDEF0123456789)

    def reset(cold=False):
        for n in names:
            g[n].value = 0
        for n, value in [('classdata', data), ('mirror', mirror), ('returned', returned), ('offset', 0xFEDCBA9876543210)]:
            g[n].value = value
        static.value = unsafe
        argv[2] = returned
        for slot in ns['slots']:
            cid = slot['type_id']
            desc = (U64 * 8).in_dll(dll, 'boom_class' + str(cid))
            T.c_uint32.from_address(T.addressof(desc) + 8).value = 0 if cold else 2
            U64.in_dll(dll, 'boom_s' + str(cid) + '_0').value = 0

    def call(name, ctx, args_=argv):
        fn = getattr(dll, name)
        fn.restype, fn.argtypes = U64, [T.POINTER(Context), T.POINTER(U64)]
        return fn(T.byref(ctx) if ctx is not None else None, args_)

    def good(name, label, value):
        assert value and not g['unexpected'].value, (name, label, {n: g[n].value for n in names})
        cases.append(dict(method=name, case=label))

    for slot in ns['slots']:
        cid = slot['type_id']
        entry = 'boom_m' + str(slot['methods'][0]['id'])
        init = 'boom_m' + str(slot['methods'][1]['id'])
        root = U64.in_dll(dll, 'boom_s' + str(cid) + '_0')
        for suffix in ('', '_body'):
            name = entry + suffix
            for offset in [0, 1, 0x7FFFFFFF, 0x100000001, 0x8000000000000000, 0xFEDCBA9876543210, 0xFFFFFFFFFFFFFFFF]:
                reset()
                ctx = context()
                g['offset'].value = offset
                result = call(name, ctx)
                good(name, 'full_u64_offset_' + hex(offset), result == 0 and ctx.kind == ctx.pending == 0 and ctx.depth == 3 and
                     [g[n].value for n in ('handle_argument', 'base_argument', 'native_receiver', 'native_base', 'native_offset', 'cast_handle', 'cast_value', 'native_calls', 'native_value')] ==
                     [handle, base, unsafe, base, offset, handle, returned, 1, returned] and static.value == unsafe)
            reset()
            ctx = context()
            argv[2] = 0
            good(name, 'nullable_reference_argument', call(name, ctx) == 0 and ctx.kind == ctx.pending == 0 and g['native_calls'].value == 1 and g['native_value'].value == 0 and g['cast_value'].value == 0)
            for field, value in [('kind', 23), ('pending', 0x123456789ABC)]:
                reset()
                ctx = context()
                setattr(ctx, field, value)
                before = bytes(ctx)
                good(name, 'incoming_' + field, call(name, ctx) == 0 and bytes(ctx) == before and g['count'].value == 0)
            reset()
            good(name, 'null_Context', call(name, None) == 0 and g['count'].value == 0)
            reset()
            ctx = context()
            good(name, 'null_argv', call(name, ctx, None) == 0 and ctx.kind == 7 and ctx.depth == 3 and g['native_calls'].value == 0)
            for helper in CUSTOM:
                reset()
                ctx = context()
                g['fail_id'].value, g['fail_pending'].value = ids[helper], 0xCAFE12345678
                g['fail_status'].value = 1
                g['cleanup_kind'].value, g['cleanup_pending'].value = 7, 0xDEAD
                good(name, 'pending_' + helper, call(name, ctx) == 0 and
                     (ctx.kind, ctx.pending, ctx.depth, ctx.pc, ctx.method, ctx.aux) == (0, 0xCAFE12345678, 3, 0x123456, 0x789ABC, 0x314159))
                reset()
                ctx = context()
                g['fail_id'].value, g['fail_kind'].value, g['fail_status'].value = ids[helper], 20, 1
                g['cleanup_kind'].value, g['cleanup_pending'].value = 7, 0xDEAD
                good(name, 'kind_' + helper, call(name, ctx) == 0 and ctx.kind == 20 and ctx.pending == 0 and ctx.depth == 3)
        reset()
        ctx = context()
        g['fail_id'].value, g['fail_pending'].value = ids['boom_class_ensure32'], 0xCAFE12345678
        g['cleanup_kind'].value = 7
        good(entry, 'getstatic_Class_ensure_pending_barrier', call(entry + '_body', ctx) == 0 and ctx.kind == 0 and ctx.pending == 0xCAFE12345678 and ctx.depth == 3 and g['native_calls'].value == 0)
        reset(True)
        ctx = context()
        good(entry, 'cold_ClassData_publication', call(entry, ctx) == 0 and root.value == data and ctx.kind == ctx.pending == 0 and ctx.depth == 3)
        for suffix in ('', '_body'):
            reset()
            ctx = context()
            good(init + suffix, 'original_initializer', call(init + suffix, ctx, None) == 0 and root.value == data and ctx.kind == ctx.pending == 0 and ctx.depth == 3)
    for ref in inputs:
        pin(ref)
    file = out / 'verification.json'
    file.write_text(json.dumps(dict(verified=True, namespace=nsref, machine=mref, case_count=len(cases), cases=cases, commands=commands,
        controlled_peer_assembly=artifact(asm), controlled_DLL=artifact(dllpath), inputs=inputs, inputs_before_after_equal=True,
        actual_generated_Code_executed=True, controlled_ASM_services=True, complete_64bit_offset_transport_checked=True,
        original_void_return_ignores_arbitrary_peer_RAX=True, reference_write_value_and_order_checked=True,
        original_MethodHandle_Unsafe_dispatcher_or_GC_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, cases=len(cases), proof=artifact(file))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiled', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    run(parser.parse_args())
