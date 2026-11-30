"""Build a native-only ASM hidden Win32 window owner; no GLFW/Java facade."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'native/providers/win32_window_owner.asm.inc'
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64')
EXPORTS = {'boom_win32_window_owner_' + name for name in ('init', 'open', 'pump', 'post', 'close')} | {'boom_win32_window_proc'}
IMPORTS = {'GetCurrentThreadId', 'GetModuleHandleExW', 'GetLastError', 'SetLastError',
           'RegisterClassExW', 'UnregisterClassW', 'CreateWindowExW', 'DestroyWindow',
           'GetWindowLongPtrW', 'SetWindowLongPtrW', 'DefWindowProcW', 'PeekMessageW',
           'DispatchMessageW', 'PostMessageW', 'PostQuitMessage'}
ABI = dict(version=1, owner_bytes=192, owner_alignment=8, config_bytes=64,
           owner_magic=0x4F574E57, config_magic=0x46435757,
           states=dict(empty=0, opening=1, ready=2, closing=3, closed=4, cleanup_retry=5),
           owner_offsets=dict(state=12, osid=16, active=20, atom=24, last_error=28,
                              hwnd=32, module=40, creation_error=48, cleanup_error=52,
                              close_requested=56, quit_seen=60, nccreate_count=64,
                              ncdestroy_count=72, destroy_count=80, messages=88,
                              user_messages=96, wparam=104, lparam=112,
                              message=120, pumped=124, self=128, callback_depth=136),
           config_offsets=dict(name=16, name_units=24, width=28, title=32, title_units=40, height=44),
           status=dict(ok=0, data=13, arguments=87, busy=170, thread=1444, state=5023),
           custom_message=0x8001, pump_limit=256, class_name_max_units=255,
           title_max_units=255, maximum_dimension=4096,
           style=0x00CF0000, extended_style=0x08000080,
           managed_oops=False, Java_callbacks=False, GLFW_ABI=False, WGL=False,
           initially_hidden=True, ShowWindow=False, original_client_started=False)


def check(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def checked(row):
    check(artifact(row['path']) == row, 'input identity changed: ' + row['path'])
    return Path(row['path'])


def save(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        if isinstance(value, str):
            stream.write(value)
        else:
            json.dump(value, stream, indent=2)
            stream.write('\n')
    return artifact(path)


def assembly(kernel=KERNEL):
    """Exact standalone wrapper; kernel is a normal reusable ASM fragment."""
    code = Path(kernel).read_text(encoding='utf-8')
    check(not any(line.strip().upper() == 'END' for line in code.splitlines()), 'fragment must not end the assembler input')
    return 'option casemap:none\n' + code + '\nEND\n'


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def execute(command, log):
    save(log.with_suffix('.command.json'), [str(item) for item in command])
    with log.open('xb') as stream:
        result = subprocess.run([str(item) for item in command], stdout=stream, stderr=subprocess.STDOUT,
                                timeout=45, creationflags=subprocess.CREATE_NO_WINDOW)
    check(result.returncode == 0, 'tool failed: ' + str(log))


def build(output, ml64, link, sdk_lib, kernel=KERNEL):
    output = Path(output).resolve()
    check(any(output.is_relative_to(ROOT / name) for name in ('.boom', 'dist')) and not output.exists(),
          'fresh project .boom/dist output required')
    output.mkdir(parents=True)
    started = time.monotonic()
    inputs = [artifact(path) for path in (Path(__file__), kernel, ml64, link,
              Path(sdk_lib) / 'kernel32.lib', Path(sdk_lib) / 'user32.lib', ROOT / 'scripts/jimage-owner-candidate.py')]
    try:
        save(output / 'owned-job.json', dict(pid=os.getpid(), per_tool_timeout_seconds=45, no_Guest=True))
        text = assembly(kernel)
        reader = module('window_owner_complete_COFF', ROOT / 'scripts/jimage-owner-candidate.py')
        units, images, coff = [], [], []
        for label in ('actual', 'canonical'):
            directory = output / label
            directory.mkdir()
            asm, obj, dll = (directory / name for name in ('owner.asm', 'owner.obj', 'win32-window-owner.dll'))
            save(asm, text)
            execute([ml64, '/nologo', '/c', '/Fo' + str(obj), asm], directory / 'assembler.log')
            normalized = reader.normalized_coff(obj)
            check(set(normalized['exports']) == EXPORTS and set(normalized['imports']) == IMPORTS,
                  'explicit native ABI/import set differs')
            check(all(not row['size'] for name, row in normalized['sections'].items() if name in ('.data', '.bss')),
                  'owner has no mutable module-global state')
            command = [link, '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/INCREMENTAL:NO',
                       '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/OUT:' + str(dll), obj,
                       Path(sdk_lib) / 'kernel32.lib', Path(sdk_lib) / 'user32.lib']
            command += ['/EXPORT:' + name for name in sorted(EXPORTS)]
            execute(command, directory / 'linker.log')
            units.append(dict(role='win32-hidden-window-owner', assembly=artifact(asm), object=artifact(obj)))
            images.append(artifact(dll))
            coff.append(normalized)
        check(coff[0] == coff[1], 'complete actual/canonical COFF differs')
        check(Path(images[0]['path']).read_bytes() == Path(images[1]['path']).read_bytes(), 'complete actual/canonical PE differs')
        check(all(artifact(row['path']) == row for row in inputs), 'build input changed')
        candidate = save(output / 'candidate.json', dict(schema='asm_win32_hidden_window_owner_candidate_v1',
            abi=ABI, units=[units[0]], actual=units[0], canonical=units[1], image=images[0], canonical_image=images[1],
            inputs=inputs, runtime_implementation='ASM plus Windows system APIs',
            GLFW_runtime=False, Java_runtime_bridge=False, native_executed=False, original_client_started=False))
        verification = save(output / 'verification.json', dict(verified=True, candidate=candidate,
            complete_COFF_equal=True, complete_PE_byte_equal=True, source_wrapper_exact=True,
            normalized_COFF_sha256=hashlib.sha256(json.dumps(coff[0], sort_keys=True).encode()).hexdigest(),
            exports=sorted(EXPORTS), imports=sorted(IMPORTS), mutable_globals=False,
            inputs_before_after_equal=True, elapsed_seconds=time.monotonic() - started))
        return dict(candidate=candidate, verification=verification)
    except BaseException as error:
        save(output / 'first-failure.json', dict(error=repr(error), traceback=traceback.format_exc(), inputs=inputs))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--ml64', type=Path, default=TOOLS / 'ml64.exe')
    parser.add_argument('--link', type=Path, default=TOOLS / 'link.exe')
    parser.add_argument('--sdk-lib', type=Path, default=SDK)
    parser.add_argument('--kernel', type=Path, default=KERNEL)
    args = parser.parse_args()
    print(json.dumps(build(args.output, args.ml64, args.link, args.sdk_lib, args.kernel)), flush=True)


if __name__ == '__main__':
    main()
