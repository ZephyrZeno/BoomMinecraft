"""Default: exact two-ML/one-LINK plan. Only Root opts into tool execution."""
import argparse
import difflib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import vulkan_java_matrix_source as S

RUNTIME = ROOT / '.boom/assembly-runtime-v143-combined-wait-ufl2-393131824107437a95fcc7033259579c'
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
PE_READER = ROOT / '.boom/post-hidden-normal-actual-graph-review-v663-a/pe-evidence-e.py'
PE_BASE = ROOT / '.boom/provider-lambda-actual-graph-v660-a/admit.py'


def validate_source(source_ref):
    proof = json.loads(S.checked(source_ref).read_bytes())
    S.need(proof['schema'] == 'vulkan_java_matrix_Source_verification_v1' and proof['verified'] and proof['Source_only'] and proof['inputs_before_after_equal'], 'Frozen actual matrix Source verification')
    for ref in proof['inputs']:
        S.checked(ref)
    contract = json.loads(S.checked(proof['contract']).read_bytes())
    actual = S.checked(proof['assembly']).read_text(encoding='utf8')
    S.need(actual == S.checked(proof['canonical_assembly']).read_text(encoding='utf8') == S.TEMPLATE.read_text(encoding='utf8').replace('; @SOURCE_METADATA@', S.metadata(contract)), 'Whole exact Source TU/metadata reproduction')
    S.need(S.audit(actual) == proof['Source_checks'], 'Exact scalar Source contract')
    return proof


def coff_pair(plan, plan_ref, output, name='machine-pair.json'):
    c = S.module('matrix713_full_COFF', ROOT / 'scripts/provider-native-artifacts.py')
    e = S.module('matrix713_symbols_COFF', S.checked(plan['PE_reader']))
    S.need(S.artifact(e.OLD.__file__) == plan['PE_base'], 'Exact mature COFF/transitive Image reader')
    a, b = [c.normalized_coff(plan[key]) for key in ('actual_object', 'canonical_object')]
    # The formal complete normalizer returns section/symbol/relocation facts;
    # public definitions and imports are independently read from actual COFF.
    symbols = []
    for key in ('actual_object', 'canonical_object'):
        obj = e.COFF(plan[key])
        try:
            symbols.append(dict(exports=sorted(obj.public), imports=sorted({row[0] for row in obj.symbols.values() if row[2] == 0 and row[4] == 2})))
        finally:
            obj.close()
    S.need(a == b and symbols[0] == symbols[1] and set(symbols[0]['exports']) == set(S.EXPORTS) and
        set(symbols[0]['imports']) == set(S.IMPORTS) and a['sections']['.pdata']['size'] == 12 and
        a['sections']['.pdata']['relocations'] == 3, 'Whole normalized COFF, independent complete symbols, typed relocations and unwind')
    return a, S.save(output / name, dict(verified=True, plan=plan_ref,
        actual_object=S.artifact(plan['actual_object']), canonical_object=S.artifact(plan['canonical_object']), normalized=a,
        complete_symbol_reader=symbols, whole_nondebug_COFF_equal=True, FRAME_count=1))


def prepare_resume(args):
    output = args.output.resolve()
    S.need(output.is_relative_to(ROOT / '.boom') and not output.exists() and not args.execute_root, 'Fresh read-only recovery plan preparation')
    old_ref = S.artifact(args.resume_from)
    old = json.loads(S.checked(old_ref).read_bytes())
    S.need(old['schema'] == 'vulkan_java_matrix_machine_plan_v1' and old['planned_ML'] == 2 and old['planned_LINK'] == 1, 'Exact old2ML/1LINK plan')
    validate_source(old['source_verification'])
    old_builder, = [ref for ref in old['inputs'] if Path(ref['path']).resolve() == Path(__file__).resolve()]
    before_ref = S.artifact(args.old_builder)
    S.need(before_ref['digest'] == old_builder['digest'], 'Exact preserved pre-fix builder bytes')
    refs = []
    for ref in old['inputs']:
        refs.append(before_ref if ref == old_builder else S.artifact(S.checked(ref)))
    old_output = args.resume_from.resolve().parent
    failure_ref = S.artifact(old_output / 'first-failure.json')
    failure = json.loads(S.checked(failure_ref).read_bytes())
    S.need(failure['plan'] == old_ref and failure['error'] == "KeyError('exports')" and len(failure['completed_processes']) == 2,
        'Only the recorded pre-LINK post-ML checker failure can use this repair')
    completed = []
    for index, stage in enumerate(('actual_ML', 'canonical_ML')):
        receipt_ref = S.artifact(old_output / (stage + '-result.json'))
        row = json.loads(S.checked(receipt_ref).read_bytes())
        S.need(row == failure['completed_processes'][index] and row['natural_exit'] == 0 and row['argv'] == old['commands'][index]['argv'], 'Actual completed natural ML record agrees with original command/failure')
        S.checked(row['log']); refs += [receipt_ref, row['log']]; completed.append(row)
    S.need(not Path(old['DLL']).exists() and not (old_output / 'component_LINK-result.json').exists(), 'No previous LINK or DLL exists')
    objects = [S.artifact(old[key]) for key in ('actual_object', 'canonical_object')]
    output.mkdir(parents=True)
    # Freeze an explicit reversible single-file Source upgrade, not an edit of
    # the old plan or of any old assembly/object/tool receipt.
    before = Path(before_ref['path']).read_bytes(); after_ref = S.artifact(__file__); after = Path(__file__).read_bytes()
    changes = []
    for tag, a0, a1, b0, b1 in difflib.SequenceMatcher(None, before.splitlines(keepends=True), after.splitlines(keepends=True), autojunk=False).get_opcodes():
        if tag != 'equal':
            changes.append(dict(old_start=a0, old_end=a1, new_start=b0, new_end=b1,
                old=b''.join(before.splitlines(keepends=True)[a0:a1]).decode('utf8'), new=b''.join(after.splitlines(keepends=True)[b0:b1]).decode('utf8')))
    restored = after.splitlines(keepends=True)
    for row in reversed(changes):
        restored[row['new_start']:row['new_end']] = row['old'].encode().splitlines(keepends=True)
    S.need(b''.join(restored) == before, 'Whole repaired builder Source inverse equals exact old plan builder')
    inverse_ref = S.save(output / 'builder-Source-inverse.json', dict(verified=True, old_plan=old_ref,
        old_builder_original=old_builder, retained_old_builder=before_ref, current_builder=after_ref,
        complete_whole_Source_inverse_equal=True, changes=changes, assembly_and_object_bytes_unchanged=True))
    plan = dict(old)
    plan.update(resume_from=old_ref, retained_old_builder=before_ref, builder_Source_inverse=inverse_ref,
        planned_ML=0, planned_LINK=1, reused_ML=2, reused_processes=completed,
        DLL=str(output / 'vulkan-java-matrix.dll'), commands=[],
        inputs=refs + [old_ref, failure_ref, before_ref, after_ref, inverse_ref, *objects])
    normalized, pair_ref = coff_pair(plan, old_ref, output, 'reused-machine-pair.json')
    plan['reused_pair'] = pair_ref; plan['inputs'].append(pair_ref)
    response = output / 'link.rsp'
    old_response, = [ref for ref in old['inputs'] if Path(ref['path']).name == 'link.rsp']
    text = S.checked(old_response).read_text(encoding='utf8')
    text = text.replace(old['DLL'], plan['DLL']).replace(str(old_output / 'vulkan-java-matrix.lib'), str(output / 'vulkan-java-matrix.lib'))
    with response.open('x', encoding='utf8', newline='\n') as stream:
        stream.write(text)
    plan['inputs'].append(S.artifact(response))
    plan['commands'] = [dict(stage='component_LINK', argv=[old['commands'][2]['argv'][0], '@' + str(response)])]
    plan['native_command'] = [sys.executable, '-B', '-I', str(ROOT / 'tests/vulkan_java_matrix_native.py'), '--execute-root-native',
        '--machine-verification', str(output / 'verification.json'), '--receipt', str(output / 'native-a.json')]
    for ref in plan['inputs']:
        S.checked(ref)
    return S.save(output / 'plan.json', plan)


def prepare(args):
    output = args.output.resolve()
    S.need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh project-ignored machine plan')
    source_ref = S.artifact(args.source_verification)
    proof = validate_source(source_ref)
    tools = args.tools_dir.resolve(strict=True)
    runtime_manifest = json.loads((args.runtime_dir / 'runtime.json').read_bytes())
    dll = args.runtime_dir / 'boom-runtime.dll'; library = args.runtime_dir / 'boom-runtime.lib'
    S.need(S.artifact(dll)['digest']['sha256'] == runtime_manifest['sha256'] == '572f28fac6ccf9851eca128929698c8d60c55d8b102972041f7f89a8dba05a26', 'Exact admitted v143 ASM validation/heap DLL')
    kernels = ['heap.asm', 'objects.asm', 'field_address.asm', 'runtime_types.asm', 'runtime_type_index.asm', 'types.asm']
    refs = [source_ref, proof['assembly'], proof['canonical_assembly'], proof['contract'], proof['ABI'], *proof['inputs'],
        *[S.artifact(path) for path in (__file__, S.__file__, tools / 'ml64.exe', tools / 'link.exe', dll, library,
            args.runtime_dir / 'runtime.json', ROOT / 'scripts/provider-native-artifacts.py', args.pe_reader, args.pe_base,
            ROOT / 'tests/vulkan_java_matrix_native.py')]]
    for name in kernels:
        ref = S.artifact(ROOT / 'native/runtime' / name)
        S.need(runtime_manifest['sources']['native/runtime/' + name] == ref['digest']['sha256'], 'Current helper Source exactly belongs to runtime DLL ' + name)
        refs.append(ref)
    output.mkdir(parents=True)
    actual = output / 'actual.obj'; canonical = output / 'canonical.obj'; image = output / 'vulkan-java-matrix.dll'
    response = output / 'link.rsp'
    lines = ['/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64', '/INCREMENTAL:NO', '/OPT:NOICF', '/DYNAMICBASE', '/NXCOMPAT', '/Brepro',
        '/OUT:"' + str(image) + '"', '/IMPLIB:"' + str(output / 'vulkan-java-matrix.lib') + '"']
    lines += ['/EXPORT:' + name for name in S.EXPORTS] + ['"' + str(actual) + '"', '"' + str(library.resolve()) + '"']
    with response.open('x', encoding='utf8', newline='\n') as stream:
        stream.write('\n'.join(lines) + '\n')
    refs.append(S.artifact(response))
    commands = [dict(stage='actual_ML', argv=[str(tools / 'ml64.exe'), '/nologo', '/c', '/Fo' + str(actual), proof['assembly']['path']]),
        dict(stage='canonical_ML', argv=[str(tools / 'ml64.exe'), '/nologo', '/c', '/Fo' + str(canonical), proof['canonical_assembly']['path']]),
        dict(stage='component_LINK', argv=[str(tools / 'link.exe'), '@' + str(response)])]
    for ref in refs:
        S.checked(ref)
    plan = dict(schema='vulkan_java_matrix_machine_plan_v1', verified=True, Source_only=True, source_verification=source_ref,
        actual_object=str(actual), canonical_object=str(canonical), DLL=str(image), commands=commands,
        runtime_DLL=S.artifact(dll), runtime_import_library=S.artifact(library),
        runtime_Source_kernels=kernels, PE_reader=S.artifact(args.pe_reader), PE_base=S.artifact(args.pe_base),
        planned_ML=2, planned_LINK=1, Native_executed=False, inputs=refs, inputs_before_after_equal=True,
        native_command=[sys.executable, '-B', '-I', str(ROOT / 'tests/vulkan_java_matrix_native.py'), '--execute-root-native',
            '--machine-verification', str(output / 'verification.json'), '--receipt', str(output / 'native-a.json')],
        original_client_GUI_or_GPU_admitted=False, full_game_ready=False)
    plan_ref = S.save(output / 'plan.json', plan)
    return execute(plan_ref, output) if args.execute_root else plan_ref


def execute(plan_ref, output):
    plan = json.loads(S.checked(plan_ref).read_bytes())
    S.need(plan['schema'] == 'vulkan_java_matrix_machine_plan_v1' and plan['verified'] and plan['Source_only'] and
        plan['planned_ML'] in (0, 2) and plan['planned_LINK'] == 1 and plan['inputs_before_after_equal'], 'Exact prepared matrix machine plan')
    validate_source(plan['source_verification'])
    for ref in plan['inputs']:
        S.checked(ref)
    S.need(any(Path(ref['path']).resolve() == Path(__file__).resolve() for ref in plan['inputs']), 'Current formal builder is bound by the plan')
    S.need(not Path(plan['DLL']).exists(), 'Never repeat a completed component LINK')
    if plan.get('resume_from'):
        S.need(plan['planned_ML'] == 0 and plan['reused_ML'] == 2 and len(plan['commands']) == 1 and plan['commands'][0]['stage'] == 'component_LINK', 'Recovered execution can run LINK only')
        reused = json.loads(S.checked(plan['reused_pair']).read_bytes())
        S.need(reused['verified'] and reused['whole_nondebug_COFF_equal'] and reused['actual_object'] == S.artifact(plan['actual_object']) and reused['canonical_object'] == S.artifact(plan['canonical_object']), 'Exact already verified real object pair reused')
        a, pair_ref = reused['normalized'], plan['reused_pair']
        processes = list(plan['reused_processes'])
    else:
        S.need(not any(Path(plan[name]).exists() for name in ('actual_object', 'canonical_object')), 'Never repeat an attempted machine pair')
        processes = []
    try:
        for command in plan['commands']:
            for ref in plan['inputs']:
                S.checked(ref)
            environment = dict(os.environ)
            temporary = output / 'tool-temporary'; temporary.mkdir(exist_ok=True)
            environment['TEMP'] = environment['TMP'] = str(temporary)
            with (output / (command['stage'] + '.log')).open('xb') as log:
                result = subprocess.run(command['argv'], cwd=output, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                    env=environment, shell=False, timeout=240, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            row = dict(stage=command['stage'], argv=command['argv'], natural_exit=result.returncode, log=S.artifact(log.name))
            processes.append(row)
            S.save(output / (command['stage'] + '-result.json'), row)
            S.need(result.returncode == 0, 'First natural machine-tool failure retained')
            if command['stage'] == 'canonical_ML':
                a, pair_ref = coff_pair(plan, plan_ref, output)
        e = S.module('matrix713_mature_PE', S.checked(plan['PE_reader']))
        S.need(S.artifact(e.OLD.__file__) == plan['PE_base'], 'Exact transitive mature Image reader')
        raw_image = Path(plan['DLL']).read_bytes()
        image = e.PE(raw_image)
        S.need(set(image.exports) == set(S.EXPORTS) and set(image.iats) == set(S.IMPORTS) and len(image.frames) == 1, 'Exact reader/data exports/three ASM service imports/one unwind')
        directory, size = image.directories[1]
        modules = []; named = []
        def string(rva):
            start = image.offset(rva)
            end = raw_image.find(b'\0', start, start + 512)
            S.need(end >= start, 'Bounded actual import string')
            return raw_image[start:end].decode('ascii')
        for offset in range(directory, directory + size, 20):
            lookup, stamp, forwarder, name, first = struct.unpack('<5I', image.at(offset, 20))
            if not any((lookup, stamp, forwarder, name, first)):
                break
            modules.append(string(name).casefold())
            for index in range(4):
                value, = struct.unpack('<Q', image.at((lookup or first) + index * 8, 8))
                if value == 0:
                    break
                S.need(value >> 63 == 0, 'Named original runtime imports only')
                named.append(string(value + 2))
        S.need(modules == ['boom-runtime.dll'] and sorted(named) == sorted(S.IMPORTS), 'Complete actual runtime DLL import ownership')
        known, pending = {}, []
        physical = e.materialize(image, plan['actual_object'], 'vulkan-java-matrix', known, pending)
        S.need(physical['verified'] and not pending and physical['runtime_function_count'] == 1 and
            physical['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'], 'Actual whole reader COFF materializes in the real component DLL')
        permissions = []
        for name, base in physical['section_bases'].items():
            section = a['sections'][name]
            if section['size']:
                area = image.virtual_section(base, section['size'])
                S.need(all(bool(section['flags'] & mask) == bool(area['flags'] & mask) for mask in (0x20000000, 0x40000000, 0x80000000)), 'Exact Source/PE section permissions')
                permissions.append(dict(section=name, rva=base, bytes=section['size'], flags=area['flags']))
        S.need(not any(row['flags'] & 0x20000000 and row['flags'] & 0x80000000 for row in image.sections), 'No writable executable section')
        physical_ref = S.save(output / 'physical-checkpoint.json', dict(verified=True, plan=plan_ref, pair=pair_ref,
            DLL=S.artifact(plan['DLL']), materialization=physical, named_import_DLLs=modules, named_imports=named,
            section_permissions=permissions, actual_exports=image.exports, actual_IAT=image.iats, actual_runtime_functions=image.frames))
        for ref in plan['inputs']:
            S.checked(ref)
        return S.save(output / 'verification.json', dict(schema='vulkan_java_matrix_machine_verification_v1', verified=True,
            plan=plan_ref, source_verification=plan['source_verification'], object_pair=pair_ref, physical_checkpoint=physical_ref,
            DLL=S.artifact(plan['DLL']), runtime_DLL=plan['runtime_DLL'], actual_object=S.artifact(plan['actual_object']),
            canonical_object=S.artifact(plan['canonical_object']), exports=list(S.EXPORTS), imports=list(S.IMPORTS), FRAME_count=1,
            complete_actual_canonical_COFF=True, actual_complete_object_materialized=True, processes=processes, ML=2, LINK=1,
            Native_executed=False, inputs=plan['inputs'], inputs_before_after_equal=True, original_Java_or_GPU_admitted=False, full_game_ready=False))
    except BaseException as error:
        S.save(output / 'first-failure.json', dict(verified=False, plan=plan_ref, error=repr(error), traceback=traceback.format_exc(), completed_processes=processes, Native_executed=False))
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--plan', type=Path)
    parser.add_argument('--resume-from', type=Path)
    parser.add_argument('--old-builder', type=Path)
    parser.add_argument('--tools-dir', type=Path, default=TOOLS)
    parser.add_argument('--runtime-dir', type=Path, default=RUNTIME)
    parser.add_argument('--pe-reader', type=Path, default=PE_READER)
    parser.add_argument('--pe-base', type=Path, default=PE_BASE)
    parser.add_argument('--execute-root', action='store_true')
    args = parser.parse_args()
    if args.resume_from:
        S.need(args.old_builder is not None and args.output is not None and args.plan is None and args.source_verification is None, 'Explicit old plan/builder and fresh recovery output')
        print(json.dumps(prepare_resume(args)), flush=True)
    elif args.plan:
        S.need(args.execute_root and args.output is None and args.source_verification is None, 'Existing plan executes only under explicit Root mode')
        print(json.dumps(execute(S.artifact(args.plan), args.plan.resolve().parent)), flush=True)
    else:
        S.need(args.output is not None and args.source_verification is not None, 'Source verification and fresh output required for preparation')
        print(json.dumps(prepare(args)), flush=True)
