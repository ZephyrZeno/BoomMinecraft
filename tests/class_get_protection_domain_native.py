"""Execute an admitted original Class native leaf with the shared PD service.

Reuses the existing controlled Class/heap/Access fixtures. The normal traced
facade is linked and source-verified, but this fixture executes only _native.
No production object is assembled again and no game process is started.
"""
import argparse
import ctypes as C
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.lib')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('class_get_pd_controlled_fixtures', ROOT/'tests/class_protection_domain_native.py')
S = load('class_get_pd_facade_source', ROOT/'scripts/class-get-protection-domain-source.py')
artifact, check, fn = T.artifact, T.check, T.fn


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8-sig'))


def save(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
        if isinstance(value, str):
            stream.write(value)
        else:
            json.dump(value, stream, indent=2)
            stream.write('\n')
    return artifact(path)


def checked(ref):
    check(artifact(ref['path']) == ref, 'Input digest changed: '+ref['path'])
    return Path(ref['path'])


def link_data_coff(path):
    """Strict comparison for this fixture's uninitialized, relocation-free data."""
    raw = Path(path).read_bytes()
    machine, count, _, symbols_at, symbol_count, optional, flags = struct.unpack_from('<HHIIIHH', raw)
    check(machine == 0x8664 and optional == 0 and flags == 0 and count == 4,
          'Unexpected fixture data COFF header')
    strings_at = symbols_at+18*symbol_count
    string_bytes = struct.unpack_from('<I', raw, strings_at)[0]
    check(strings_at+string_bytes == len(raw), 'Fixture COFF string table bounds')
    sections, by_id = {}, {}
    for index in range(1, count+1):
        at = 20+40*(index-1)
        name = raw[at:at+8].rstrip(b'\0').decode('ascii')
        virtual_size, virtual_at, size, data, relocs, lines, nrel, nline, characteristics = struct.unpack_from('<IIIIIIHHI', raw, at+8)
        check(name in ('.text$mn', '.data', '.bss', '.debug$S') and name not in sections
              and virtual_size == virtual_at == relocs == lines == nrel == nline == 0,
              'Fixture data sections must have no relocations/virtual addresses')
        check((name == '.bss' and size == 144 and data == 0 and not characteristics & 0x20000000)
              or (name in ('.text$mn', '.data') and size == data == 0)
              or (name == '.debug$S' and 20+40*count <= data <= data+size <= symbols_at),
              'Unexpected initialized/executable fixture bytes')
        sections[name] = dict(size=size, flags=characteristics)
        by_id[index] = name
    symbols = []
    index = 0
    while index < symbol_count:
        at = symbols_at+18*index
        name = raw[at:at+8]
        if name[:4] == bytes(4):
            offset = struct.unpack_from('<I', name, 4)[0]
            check(4 <= offset < string_bytes, 'Fixture symbol name bounds')
            end = raw.index(b'\0', strings_at+offset, strings_at+string_bytes)
            name = raw[strings_at+offset:end]
        name = name.rstrip(b'\0').decode('ascii')
        value, section, kind, storage, aux = struct.unpack_from('<IhHBB', raw, at+8)
        check(section <= count and index+aux < symbol_count, 'Fixture symbol bounds')
        if section != count:  # Only the .debug$S section's physical length differs.
            symbols.append((name, value, by_id.get(section, section), kind, storage,
                            raw[at+18:at+18*(aux+1)].hex()))
        index += aux+1
    sections.pop('.debug$S')
    return dict(machine=machine, flags=flags, sections=sections, symbols=symbols)


def admitted(args):
    candidate, proof = read(args.candidate), read(args.verification)
    shared_candidate, shared_proof = read(args.shared_candidate), read(args.shared_verification)
    check(proof['verified'] and proof['candidate'] == artifact(args.candidate)
          and proof['complete_COFF_equal'], 'Exact production candidate proof required')
    check(shared_proof['verified'] and shared_proof['candidate'] == artifact(args.shared_candidate)
          and shared_proof['complete_COFF_equal'], 'Exact shared-service proof required')
    check(len(candidate['units']) == 1, 'Facade-only candidate required')
    unit = candidate['units'][0]
    check(unit['role'] == 'class-protection-domain-native', 'Original Class facade role required')
    shared = next(u for u in shared_candidate['units'] if u['role'] == 'class-protection-domain-service')
    check(candidate['shared_service_unit_not_added'] == shared
          and candidate['additional_objects'] == [unit['object']]
          and candidate['actual_replacements'] == []
          and candidate['additional_oop_roots'] == [], 'Shared service must not be duplicated')
    model = read(checked(candidate['source_model']))
    native = read(checked(model['original_native']))
    S.validate_native(native)
    expected = S.assembly(native, T.F.native_adapter)
    for current in (unit, shared):
        for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            checked(current[key])
        check(T.O.normalized_coff(current['object']['path']) ==
              T.O.normalized_coff(current['canonical_object']['path']), 'Complete COFF equality required')
    for key in ('assembly', 'canonical_assembly'):
        check(checked(unit[key]).read_text(encoding='utf-8') == expected,
              'Original native adapter whole source differs')
    check(unit['exports'] == [f"boom_m{native['method']}", f"boom_m{native['method']}_native"],
          'Unexpected native exports')
    return unit, shared, native


def worker(args):
    out = args.output.resolve()
    config = read(out/'worker-input.json')
    before = config['inputs']
    for ref in before:
        checked(ref)
    original = T.Fixture

    class NativeFixture(original):
        def call(self, ident=None, *, receiver=None, pool=None, operation=0, ctx=None):
            if receiver is None:
                receiver = self.mirrors[ident]
            argv = (T.Q*1)(receiver)
            if pool is not None or operation:
                return fn(self.dll, 'boom_class_protection_domain_service', T.P, T.P, T.P, T.P, T.U)(
                    C.byref(ctx or self.ctx), C.addressof(argv), pool or self.pool_addr, operation)
            return fn(self.dll, config['native_export'], T.P, T.P, T.P)(
                C.byref(ctx or self.ctx), C.addressof(argv))

    T.Fixture = NativeFixture
    try:
        with os.add_dll_directory(str(out/'actual')):
            runtime = C.WinDLL(str(out/'actual'/'boom-runtime.dll'))
            dll = C.WinDLL(str(out/'actual'/'class-get-protection-domain.dll'))
            results = T.cases(runtime, dll)
        check(len(results) == 17 and all(row['passed'] for row in results), '17 native cases required')
        for ref in before:
            checked(ref)
        save(out/'cases.json', results)
        save(out/'worker-verification.json', dict(verified=True, case_count=len(results),
            native_leaf_from_actual_adapter_object_executed=True, outer_traced_facade_executed=False,
            all_fixture_heaps_closed=True, inputs_before_after_equal=True))
    finally:
        T.Fixture = original


def main(args):
    if args.worker:
        return worker(args)
    unit, shared, native = admitted(args)
    if args.validate_inputs_only:
        print(json.dumps(dict(verified=True, production_object=unit['object'],
                              shared_service_object=shared['object'], execution_performed=False)))
        return
    out = args.output.resolve()
    check(os.name == 'nt' and out != ROOT/'.boom' and out.is_relative_to(ROOT/'.boom')
          and not out.exists(), 'Fresh ignored project output required')
    out.mkdir(parents=True)
    stage, start = 'input-admission', time.monotonic()
    inputs = [artifact(path) for path in (Path(__file__), Path(T.__file__), Path(S.__file__),
        Path(T.F.__file__), Path(T.O.__file__), Path(T.B.__file__), args.candidate, args.verification,
        args.shared_candidate, args.shared_verification, args.fixture_object, args.runtime_library,
        args.runtime_dll, TOOLS/'ml64.exe', TOOLS/'link.exe', SDK)]
    inputs += [u[key] for u in (unit, shared)
               for key in ('assembly', 'object', 'canonical_assembly', 'canonical_object')]
    try:
        save(out/'owned-job.json', dict(pid=os.getpid(), scope='small DLL and isolated native test child',
                                      native_timeout_seconds=60))
        save(out/'inputs-before.json', inputs)
        # These are unused by the executed _native leaf. The real production
        # facade imports remain intact; no fixture enters a synthetic Java frame.
        text = f'''OPTION CASEMAP:NONE
.data?
ALIGN 8
PUBLIC boom_class{native['class_id']}
boom_class{native['class_id']} BYTE 64 DUP(?)
PUBLIC boom_trace_pool
boom_trace_pool BYTE 48 DUP(?)
PUBLIC boom_trace_method{native['method']}
boom_trace_method{native['method']} BYTE 32 DUP(?)
END
'''
        exports = [f"boom_m{native['method']}_native", 'boom_class_protection_domain_service',
            'boom_class_protection_domain_pool', 'boom_java_class_pool', 'boom_provider_access_pool',
            'fixture_writer_enter', 'fixture_writer_exit']
        fixture_units, dlls = [], []
        for suffix in ('actual', 'canonical'):
            stage = suffix+'-fixture-data-and-small-LINK'
            directory = out/suffix
            directory.mkdir()
            asm, obj = directory/'unexecuted-facade-link-data.asm', directory/'unexecuted-facade-link-data.obj'
            save(asm, text)
            result = subprocess.run([str(TOOLS/'ml64.exe'), '/nologo', '/c', '/Fo'+str(obj), str(asm)],
                capture_output=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
            (directory/'ml64.log').write_bytes(result.stdout+result.stderr)
            check(result.returncode == 0, 'Fixture-only data assembly failed')
            fixture_units.append(dict(assembly=artifact(asm), object=artifact(obj)))
            dll = directory/'class-get-protection-domain.dll'
            object_key = 'object' if suffix == 'actual' else 'canonical_object'
            command = [str(TOOLS/'link.exe'), '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64',
                '/NODEFAULTLIB', '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/OUT:'+str(dll),
                unit[object_key]['path'], shared[object_key]['path'], str(args.fixture_object), str(obj),
                str(args.runtime_library), str(SDK), *['/EXPORT:'+name for name in exports]]
            result = subprocess.run(command, capture_output=True, timeout=60,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
            (directory/'link.log').write_bytes(result.stdout+result.stderr)
            check(result.returncode == 0, 'Small native DLL link failed')
            shutil.copyfile(args.runtime_dll, directory/'boom-runtime.dll')
            dlls.append(artifact(dll))
        check(link_data_coff(fixture_units[0]['object']['path']) ==
              link_data_coff(fixture_units[1]['object']['path']), 'Fixture data complete COFF differs')
        check(Path(dlls[0]['path']).read_bytes() == Path(dlls[1]['path']).read_bytes(),
              'Full actual/canonical native DLL differs')
        stage = 'isolated-native-leaf-cases'
        save(out/'worker-input.json', dict(native_export=f"boom_m{native['method']}_native", inputs=inputs))
        command = [sys.executable, str(Path(__file__).resolve()), '--worker', '--output', str(out)]
        result = subprocess.run(command, capture_output=True, timeout=60,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        (out/'worker.log').write_bytes(result.stdout+result.stderr)
        check(result.returncode == 0, 'Isolated native leaf worker failed')
        work = read(out/'worker-verification.json')
        check(work['verified'] and work['case_count'] == 17, 'Native worker receipt required')
        for ref in inputs:
            checked(ref)
        proof = dict(verified=True, production_candidate=artifact(args.candidate),
            production_verification=artifact(args.verification), production_object=unit['object'],
            shared_service=shared['object'], fixture_units=fixture_units, DLLs=dlls,
            complete_fixture_COFF_equal=True, complete_PE_byte_equal=True,
            native_leaf_from_actual_adapter_object_executed=True, outer_traced_facade_executed=False,
            original_runtime_Class_load_and_typeid=True, case_count=17, cases=artifact(out/'cases.json'),
            worker_verification=artifact(out/'worker-verification.json'),
            all_fixture_heaps_closed=True, all_owners_heaps_closed=True,
            original_Java_PD_constructor_or_public_Class_wrapper_executed=False,
            whole_VM_executed=False, production_objects_reassembled=False,
            inputs_before_after_equal=True, inputs=inputs, elapsed_seconds=time.monotonic()-start)
        ref = save(out/'verification.json', proof)
        print(json.dumps(dict(verified=True, verification=ref, case_count=17)), flush=True)
    except BaseException as exc:
        save(out/'first-failure.json', dict(stage=stage, error=repr(exc), traceback=traceback.format_exc()))
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--validate-inputs-only', action='store_true')
    for key in ('output', 'candidate', 'verification', 'shared-candidate', 'shared-verification',
                'fixture-object', 'runtime-library', 'runtime-dll'):
        parser.add_argument('--'+key, type=Path)
    main(parser.parse_args())
