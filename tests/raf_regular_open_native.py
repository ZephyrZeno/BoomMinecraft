"""Verify the two regular-file helpers in the paired RAF object on Windows x64.

Only the two helpers are invoked. ReadFile and WriteFile probe actual handle
permissions from the fixture and do not exercise Java read or write methods.
"""
from contextlib import contextmanager
from pathlib import Path
import argparse
import ctypes as c
import importlib.util
import json
import os
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('raf_open_test_artifacts', ROOT/'scripts/original-source-delta.py')
M = load('raf_open_test_memory', ROOT/'tests/native_memory_owner.py')
F = load('raf_open_test_contract', ROOT/'scripts/raf-regular-open-source.py')

# Capture all three return registers before the caller can reuse them.
CAPTURE = """option casemap:none
EXTERN boom_raf_regular_mode:PROC
.code
PUBLIC capture_mode
capture_mode PROC FRAME
 sub rsp,40
 .allocstack 40
 .endprolog
 mov QWORD PTR [rsp+32],rdx
 call boom_raf_regular_mode
 mov rcx,QWORD PTR [rsp+32]
 mov DWORD PTR [rcx],eax
 mov DWORD PTR [rcx+4],edx
 mov DWORD PTR [rcx+8],r8d
 add rsp,40
 ret
capture_mode ENDP
"""


def test_calls(dll, out):
    lib = c.WinDLL(str(dll), use_last_error=True)
    api = c.WinDLL('kernel32', use_last_error=True)
    capture = lib.capture_mode
    capture.argtypes = [c.c_uint32, c.POINTER(c.c_uint32)]
    capture.restype = None
    open_file = lib.boom_raf_open_regular
    open_file.argtypes = [c.c_wchar_p, c.c_uint32]
    open_file.restype = c.c_void_p
    api.CloseHandle.argtypes = [c.c_void_p]
    for fn in (api.ReadFile, api.WriteFile):
        fn.argtypes = [c.c_void_p, c.c_void_p, c.c_uint32, c.POINTER(c.c_uint32), c.c_void_p]
    invalid = c.c_void_p(-1).value
    rows = []

    @contextmanager
    def opened(path, mode):
        handle = open_file(str(path), mode)
        assert handle not in (None, invalid), (mode, c.get_last_error())
        try:
            yield handle
        finally:
            assert api.CloseHandle(handle)

    params = {1: (3, 0x80000000, 128), 2: (4, 0xc0000000, 128),
              6: (4, 0xc0000000, 0x80000080), 10: (4, 0xc0000000, 0x80000080)}
    for mode in [*range(32), 0x10002, 0xffffffff]:
        path = out/f'普通文件 {mode}.bin'
        regs = (c.c_uint32*3)()
        capture(mode, regs)
        assert tuple(regs) == params.get(mode, (0, 0, 0))
        if mode not in params:
            assert open_file(str(path), mode) == invalid and not path.exists()
            rows.append(dict(mode=mode, rejected=True))
            continue
        if mode == 1:
            assert open_file(str(path), mode) == invalid and c.get_last_error() == 2
            assert not path.exists()
        else:
            with opened(path, mode):
                assert path.stat().st_size == 0
        payload = b'preserve\x00contents'
        path.write_bytes(payload)
        with opened(path, mode) as h, opened(path, 2):
            buf = c.create_string_buffer(len(payload))
            size = c.c_uint32()
            assert api.ReadFile(h, buf, len(buf), c.byref(size), None)
            assert size.value == len(payload) and buf.raw == payload
            ok = api.WriteFile(h, b'+', 1, c.byref(size), None)
            if mode == 1:
                assert not ok and c.get_last_error() == 5
            else:
                assert ok and size.value == 1
        assert path.read_bytes() == payload+(b'' if mode == 1 else b'+')
        assert open_file(str(out/'missing'/path.name), mode) == invalid
        assert not (out/'missing').exists()
        rows.append(dict(mode=mode, parameters=list(regs), preserved=True,
                         created=mode != 1, writable=mode != 1, shared=True))
    return rows


def run(machine, output):
    assert os.name == 'nt' and __debug__
    out = output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    proof = A.artifact(machine)
    data = json.loads(A.checked(proof).read_bytes())
    assert data['verified'] and data['complete_COFF_equal']
    unit, = data['units']
    assert unit['role'] == 'RAF-Context32-shared-provider' and unit['complete_COFF_equal']
    assert F.restore(A.checked(unit['assembly']).read_text('utf8')) == A.checked(unit['original_assembly']).read_text('utf8')
    out.mkdir(parents=True)
    tool = M.TOOLS
    sync = M.SDK.with_name('Synchronization.lib')
    pins = [proof, unit['object'], unit['assembly'], unit['original_assembly'], unit['canonical_object']]
    pins += [A.artifact(p) for p in [__file__, F.__file__, M.__file__, F.OPEN, F.C.KERNEL,
                                    M.SDK, sync, tool/'ml64.exe', tool/'link.exe']]

    def invoke(stage, args):
        log = out/(stage+'.log')
        with log.open('xb') as stream:
            result = subprocess.run([str(v) for v in args], cwd=out, stdout=stream, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=90)
        assert not result.returncode, log
        pins.append(A.artifact(log))

    # Unreached references of the surrounding Java service fail on execution.
    peers = [name for name in unit['imports'] if name.startswith('boom_')]
    assert all(name.isascii() and name.isidentifier() for name in peers)
    source, obj, dll = out/'capture.asm', out/'capture.obj', out/'native-test.dll'
    labels = ''.join(f'PUBLIC {n}\n{n} LABEL BYTE\n ud2\n' for n in peers)
    source.write_text(CAPTURE+labels+'END\n', encoding='utf8')
    invoke('assemble', [tool/'ml64.exe', '/nologo', '/c', '/Fo'+str(obj), source])
    invoke('link', [tool/'link.exe', '/nologo', '/dll', '/noentry', '/machine:x64', '/nodefaultlib',
                    '/out:'+str(dll), A.checked(unit['object']), obj, M.SDK, sync,
                    '/export:capture_mode', '/export:boom_raf_open_regular'])
    pins.extend(A.artifact(p) for p in (source, obj, dll))
    results = test_calls(dll, out)
    for ref in pins:
        A.checked(ref)
    M.write(out/'verification.json', dict(verified=True, machine=proof, isolated=True, native_results=results,
        real_CreateFileW=True, handle_permissions_only=True, inputs=pins, full_game_ready=False))
    print('Windows native results', len(results), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('machine', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    run(args.machine, args.output)
