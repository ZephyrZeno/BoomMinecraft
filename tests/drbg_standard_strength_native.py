"""Execute original DRBG integer strength rounding with controlled ASM peers."""
from pathlib import Path
import argparse, ctypes, importlib.util, json, re, subprocess

ROOT = Path(__file__).resolve().parents[1]
TOOL = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
spec = importlib.util.spec_from_file_location('strength_native_pins', ROOT / 'scripts/original-source-delta.py')
A = importlib.util.module_from_spec(spec); spec.loader.exec_module(A)


class Context(ctypes.Structure):
    _fields_ = [('kind', ctypes.c_uint32), ('pc', ctypes.c_uint32), ('method', ctypes.c_uint32),
                ('depth', ctypes.c_uint32), ('pending', ctypes.c_uint64), ('aux', ctypes.c_uint64)]


def run(args):
    source_ref = A.artifact(args.source); source = json.loads(A.checked(source_ref).read_bytes())
    machine_ref = A.artifact(args.machine); machine = json.loads(A.checked(machine_ref).read_bytes())
    current = json.loads(A.checked(source['new_source']).read_bytes())
    matches = [uid for uid in source['source_delta']['new_method_ids'] if current['selected_methods'][str(uid)]['name'] == 'getStandardStrength'
               and current['selected_methods'][str(uid)]['descriptor'] == '(I)I']
    assert len(matches) == 1; uid = matches[0]
    code, = [u for u in machine['units'] if u['role'] == 'DRBG-algorithm-original-Java-Code']
    assert code['complete_COFF_equal'] and machine['Source'] == source_ref
    text = A.checked(code['assembly']).read_text(encoding='utf8')
    externs = dict(re.findall(r'^EXTERN (boom_\w+):(PROC|BYTE)$', text, re.M))
    assert all(name in externs for name in ('boom_class_ensure32', 'boom_trace_enter', 'boom_trace_leave'))
    fixture = 'option casemap:none\n.data\nPUBLIC test_unexpected\ntest_unexpected QWORD 0\n'
    for key in ('ensure', 'enter', 'leave'):
        fixture += f'PUBLIC test_{key}\ntest_{key} QWORD 0\n'
    fixture += '.data?\nALIGN 16\n'
    for name, kind in externs.items():
        if kind == 'BYTE':
            fixture += f'PUBLIC {name}\n{name} QWORD 16 DUP(?)\n'
    fixture += '.code\n'
    for name, kind in externs.items():
        if kind != 'PROC':
            continue
        if name == 'boom_class_ensure32':
            body = ' inc QWORD PTR [test_ensure]\n xor eax,eax\n ret\n'
        elif name == 'boom_trace_enter':
            body = ' inc QWORD PTR [test_enter]\n mov QWORD PTR [rdx],1\n xor eax,eax\n ret\n'
        elif name == 'boom_trace_leave':
            body = ' inc QWORD PTR [test_leave]\n xor eax,eax\n ret\n'
        else:
            body = ' inc QWORD PTR [test_unexpected]\n xor eax,eax\n ret\n'
        fixture += f'PUBLIC {name}\n{name} PROC\n{body}{name} ENDP\n'
    fixture += 'END\n'
    out = args.output.resolve(); assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True); asm = out / 'controlled-peers.asm'; asm.write_text(fixture, encoding='ascii')
    obj, dllpath = out / 'controlled-peers.obj', out / 'strength.dll'

    def command(argv, name):
        with (out / (name + '.log')).open('xb') as log:
            result = subprocess.run(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode == 0, name
    command([str(TOOL / 'ml64.exe'), '/nologo', '/c', '/Fo' + str(obj), str(asm)], 'assemble')
    exports = ['boom_m' + str(uid), 'test_unexpected', 'test_ensure', 'test_enter', 'test_leave']
    command([str(TOOL / 'link.exe'), '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64',
             '/OUT:' + str(dllpath), str(obj), str(A.checked(code['object']))] + ['/EXPORT:' + name for name in exports], 'link')
    dll = ctypes.WinDLL(str(dllpath)); fn = getattr(dll, 'boom_m' + str(uid))
    fn.restype = ctypes.c_uint64; fn.argtypes = [ctypes.POINTER(Context), ctypes.POINTER(ctypes.c_uint64)]
    counters = {name: ctypes.c_uint64.in_dll(dll, 'test_' + name) for name in ('unexpected', 'ensure', 'enter', 'leave')}
    values = [(-2147483648,112),(-1,112),(0,112),(1,112),(111,112),(112,112),(113,128),
              (127,128),(128,128),(129,192),(191,192),(192,192),(193,256),(255,256),(256,256)]
    cases = []
    for value, expected in values:
        for high in (0, 0xDEADBEEF00000000):
            for counter in counters.values():
                counter.value = 0
            ctx = Context(0, 0x1122, 0x3344, 3, 0, 0x5566778899)
            argv = (ctypes.c_uint64 * 1)(high | (value & 0xFFFFFFFF))
            actual = fn(ctypes.byref(ctx), argv)
            assert actual == expected and ctx.kind == ctx.pending == 0 and ctx.depth == 3
            assert [counters[name].value for name in ('unexpected', 'ensure', 'enter', 'leave')] == [0,1,1,1]
            cases.append(dict(input_signed_I32=value, high_bits=high, result=actual, expected=expected))
    inputs = [source_ref, source['new_source'], machine_ref, code['assembly'], code['object'], code['canonical_object'],
              A.artifact(__file__), A.artifact(A.__file__), A.artifact(TOOL / 'ml64.exe'), A.artifact(TOOL / 'link.exe')]
    for ref in inputs:
        A.checked(ref)
    path = out / 'verification.json'
    path.write_text(json.dumps(dict(verified=True, actual_original_method_UID=uid, actual_original_Code_object=code['object'],
        cases=cases, fixture=A.artifact(asm), DLL=A.artifact(dllpath), inputs=inputs, inputs_before_after_equal=True,
        controlled_Class_and_Trace_peers=True, original_integer_method_executed=True,
        error_and_allocation_paths_executed=False, complete_original_runtime_executed=False,
        original_game_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, native_cases=len(cases), original_UID=uid, receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'machine', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
