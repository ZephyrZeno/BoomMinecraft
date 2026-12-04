"""Build the ASM GUI capture composition; reuse all five admitted component objects."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import vulkan_gui_uniform_capture_source as S
import vulkan_java_color_build as E

C = E.C
MACHINES = dict(
    matrix='.boom/vulkan-java-matrix-v713-a/machine-b/verification.json',
    color='.boom/vulkan-java-color-v716-a/machine-a/verification.json',
    presence='.boom/vulkan-java-uniform-presence-v717-a/machine-a/verification.json',
    thread='.boom/vulkan-java-render-thread-v721-a/machine-a/verification.json',
    writer='.boom/vulkan-ui-uniform-runtime-v667-a/machine-a/verification.json')


def prepare(args):
    out = C.ignored(args.output)
    S.need(not out.exists(), 'Fresh immutable capture machine output')
    source = S.artifact(args.source_verification)
    proof, _ = S.validate(source)
    reused, refs = [], [source, S.artifact(__file__), S.artifact(S.__file__),
                        S.artifact(C.__file__), S.artifact(C.COFF_READER), *proof['inputs'],
                        proof['assembly'], proof['canonical_assembly']]
    exports = set(S.EXPORTS)
    imports = set()
    for name in MACHINES:
        ref = S.artifact(getattr(args, name + '_machine'))
        machine = S.read(ref)
        S.need(machine['verified'] and machine['inputs_before_after_equal'], 'Existing component authority ' + name)
        original = S.read(machine['source_verification'])
        current = S.read(proof['components'][name])
        S.need(original['assembly']['digest'] == current['assembly']['digest'], 'Actual original Source bytes ' + name)
        if name == 'writer':
            unit, = [row for row in machine['units'] if row['mode'] == 'actual']
            obj, asm = unit['object'], unit['assembly']
            S.need(machine['complete_nondebug_COFF_equal'], 'Existing entire writer pair')
            exports.update(S.U.EXPORTS)
        else:
            obj, asm = machine['actual_object'], original['assembly']
            S.need(machine['complete_actual_canonical_COFF'] and machine['actual_complete_object_materialized'],
                   'Existing entire reader pair and physical ownership ' + name)
            exports.update(S.READERS[name].EXPORTS)
            imports.update(S.READERS[name].IMPORTS)
        S.need(asm['digest'] == current['assembly']['digest'], 'Reused object belongs to current whole Source ' + name)
        reused.append(dict(role=name, object=obj, assembly=asm, machine=ref))
        refs += [ref, machine['source_verification'], obj, asm]
    tools = args.tools_dir.resolve(strict=True)
    runtime = S.artifact(args.runtime_dir / 'boom-runtime.dll')
    library = S.artifact(args.runtime_dir / 'boom-runtime.lib')
    S.need(runtime['digest']['sha256'] == '572f28fac6ccf9851eca128929698c8d60c55d8b102972041f7f89a8dba05a26' and
           library['digest']['sha256'] == 'ed18922b208176db0ca95c8983338a3746c372d40b21b64bf42bf345cf57eb80', 'Exact ASM runtime pair')
    readers = dict(COFF_reader=S.artifact(C.COFF_READER), PE_reader=S.artifact(args.pe_reader),
                   PE_base_reader=S.artifact(args.pe_base))
    refs += [runtime, library, *readers.values(), S.artifact(tools / 'ml64.exe'), S.artifact(tools / 'link.exe')]
    refs = S.unique(refs)
    for ref in refs:
        S.checked(ref)
    out.mkdir(parents=True)
    units = [dict(role='capture', object=str(out / 'actual.obj'), assembly=proof['assembly']), *reused]
    paths = {key: str(out / file) for key, file in dict(actual_object='actual.obj', canonical_object='canonical.obj',
        DLL='vulkan-gui-uniform-capture.dll', import_library='vulkan-gui-uniform-capture.lib',
        response='link.rsp', pair='object-pair.json', physical='physical-checkpoint.json', receipt='verification.json').items()}
    rsp = ['/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64', '/INCREMENTAL:NO', '/OPT:NOICF',
        '/DYNAMICBASE', '/NXCOMPAT', '/Brepro', '/OUT:"' + paths['DLL'] + '"', '/IMPLIB:"' + paths['import_library'] + '"',
        *['/EXPORT:' + name for name in sorted(exports)], '"' + paths['actual_object'] + '"',
        *['"' + row['object']['path'] + '"' for row in reused], '"' + library['path'] + '"']
    response = S.save(paths['response'], '\n'.join(rsp) + '\n')
    refs.append(response)
    commands = [dict(stage=mode + '_ML', argv=[str(tools / 'ml64.exe'), '/nologo', '/c',
        '/Fo' + paths[mode + '_object'], proof['assembly' if mode == 'actual' else 'canonical_assembly']['path']],
        log=str(out / (mode + '-ml.log'))) for mode in ('actual', 'canonical')]
    commands.append(dict(stage='capture_LINK', argv=[str(tools / 'link.exe'), '@' + response['path']], log=str(out / 'link.log')))
    return S.save(out / 'plan.json', dict(schema='vulkan_gui_uniform_capture_plan_v1', verified=True,
        source_verification=source, output=str(out), output_paths=paths, tools=str(tools), readers=readers,
        runtime_DLL=runtime, units=units, exports=sorted(exports), imports=sorted(imports), commands=commands,
        inputs=refs, inputs_before_after_equal=True, planned_ML=2, planned_LINK=1, full_game_ready=False))


def execute(plan_ref):
    plan = S.read(plan_ref)
    S.need(plan['schema'] == 'vulkan_gui_uniform_capture_plan_v1' and plan['verified'], 'Exact capture plan')
    for ref in plan['inputs']:
        S.checked(ref)
    S.validate(plan['source_verification'])
    out = C.ignored(plan['output'])
    p = plan['output_paths']
    S.need(S.checked(plan_ref).parent == out and
           all(C.ignored(path).parent == out for path in p.values()) and
           S.artifact(__file__) in plan['inputs'], 'Plan belongs to the current builder and isolated output')
    source = S.read(plan['source_verification'])
    expected_commands = [dict(stage=mode + '_ML', argv=[str(Path(plan['tools']) / 'ml64.exe'), '/nologo', '/c',
        '/Fo' + p[mode + '_object'], source['assembly' if mode == 'actual' else 'canonical_assembly']['path']],
        log=str(out / (mode + '-ml.log'))) for mode in ('actual', 'canonical')]
    expected_commands.append(dict(stage='capture_LINK', argv=[str(Path(plan['tools']) / 'link.exe'), '@' + p['response']],
                                  log=str(out / 'link.log')))
    S.need(plan['commands'] == expected_commands, 'Only the planned two assemblies and local link')
    S.need(not any(Path(p[key]).exists() for key in ('actual_object', 'canonical_object', 'DLL', 'receipt')),
           'Do not repeat an attempted machine cohort')
    c, e = C.readers(plan['readers'])
    processes = []
    try:
        for command in plan['commands'][:2]:
            processes.append(C.run(command, out, Path(plan['tools'])))
            S.need(processes[-1]['exit_code'] == 0, 'Natural assembler failure preserved')
        a, b = (c.normalized_coff(p[key]) for key in ('actual_object', 'canonical_object'))
        S.need(a == b, 'Complete nondebug capture COFF, symbols, relocs and unwind match')
        obj = e.COFF(p['actual_object'])
        try:
            actual_imports = sorted({row[0] for row in obj.symbols.values() if row[2] == 0 and row[4] == 2})
            expected = sorted(re.findall(r'^EXTERN (\w+):(?:PROC|QWORD|BYTE)$', S.TEMPLATE.read_text(), re.M))
            S.need(set(obj.public) == set(S.EXPORTS) and actual_imports == expected, 'Exact new public/import definitions')
        finally:
            obj.close()
        pair = S.save(p['pair'], dict(verified=True, normalized=a, actual_object=S.artifact(p['actual_object']),
            canonical_object=S.artifact(p['canonical_object']), whole_nondebug_COFF_equal=True))
        processes.append(C.run(plan['commands'][2], out, Path(plan['tools'])))
        S.need(processes[-1]['exit_code'] == 0, 'Natural linker failure preserved')
        image = e.PE(Path(p['DLL']).read_bytes())
        S.need(set(image.exports) == set(plan['exports']) and set(image.iats) == set(plan['imports']),
               'Entire DLL export/IAT scope; no graphics/JVM fallback')
        raw = Path(p['DLL']).read_bytes()
        directory, size = image.directories[1]
        modules, terminated = [], False
        for at in range(directory, directory + size - 19, 20):
            row = struct.unpack('<5I', image.at(at, 20))
            if not any(row):
                terminated = True
                break
            start = image.offset(row[3])
            end = raw.find(b'\0', start, start + 128)
            S.need(end >= start, 'Bounded actual import DLL name')
            modules.append(raw[start:end].decode('ascii').casefold())
        S.need(terminated and modules == ['boom-runtime.dll'], 'Only the exact actual ASM runtime DLL is imported')
        units = [dict(row, object=S.artifact(row['object']) if isinstance(row['object'], str) else row['object']) for row in plan['units']]
        known, pending, physical = {}, [], []
        for row in units:
            material = e.materialize(image, S.checked(row['object']), row['role'], known, pending)
            S.need(material['verified'] and material['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],
                   'Complete actual object materialization ' + row['role'])
            physical.append(dict(role=row['role'], object=row['object'], materialization=material))
        S.need(not pending and len(units) == 6 and sum(row['materialization']['runtime_function_count'] for row in physical) == len(image.frames),
               'Every composed object and runtime frame accounted for')
        S.need(not any(s['flags'] & 0x20000000 and s['flags'] & 0x80000000 for s in image.sections), 'No writable executable sections')
        checkpoint = S.save(p['physical'], dict(verified=True, DLL=S.artifact(p['DLL']), units=physical,
            all_six_actual_objects_materialized=True, exports=image.exports, imports=image.iats,
            imported_DLLs=modules, frames=image.frames))
        for ref in plan['inputs']:
            S.checked(ref)
        return S.save(p['receipt'], dict(schema='vulkan_gui_uniform_capture_machine_v1', verified=True,
            plan=plan_ref, source_verification=plan['source_verification'], DLL=S.artifact(p['DLL']), runtime_DLL=plan['runtime_DLL'],
            units=units, exports=plan['exports'], imports=plan['imports'], object_pair=pair, physical_checkpoint=checkpoint,
            complete_actual_canonical_COFF=True, all_six_actual_objects_materialized=True,
            ML=2, LINK=1, processes=processes, inputs=plan['inputs'], inputs_before_after_equal=True,
            Native_GPU_executed=False, production_client_admitted=False, full_game_ready=False))
    except BaseException as error:
        S.save(out / 'first-failure.json', dict(verified=False, error=repr(error), traceback=traceback.format_exc(), processes=processes))
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--plan', type=Path)
    parser.add_argument('--source-verification', type=Path)
    parser.add_argument('--tools-dir', type=Path, default=C.TOOLS)
    parser.add_argument('--runtime-dir', type=Path, default=E.RUNTIME)
    parser.add_argument('--pe-reader', type=Path, default=E.PE)
    parser.add_argument('--pe-base', type=Path, default=E.BASE)
    parser.add_argument('--execute-root', action='store_true')
    for name, path in MACHINES.items():
        parser.add_argument('--' + name + '-machine', type=Path, default=ROOT / path)
    args = parser.parse_args()
    if args.plan:
        S.need(args.execute_root, '--plan requires explicit execution mode')
        result = execute(S.artifact(args.plan))
    else:
        S.need(args.source_verification is not None, 'Source verification required')
        result = prepare(args)
        if args.execute_root:
            result = execute(result)
    print(json.dumps(result), flush=True)
