"""Prepare, then explicitly build one paired ASM registry component DLL.

The default only freezes existing inputs and a two-ML/one-LINK plan. Only
--execute-root launches those tools. This driver never loads the resulting DLL
or starts Java/Minecraft. The admitted PE engine paths are explicit CLI inputs.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import traceback


sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'native/runtime/class_loading.asm'
ABI = ROOT / 'native-config/class-loading-abi.json'
COFF_READER = ROOT / 'scripts/provider-native-artifacts.py'
TOOLS = Path('D:/Dev/BuildTools/VC/Tools/MSVC/14.44.35207/bin/Hostx64/x64')
SDK = Path('C:/Program Files (x86)/Windows Kits/10/Lib/10.0.26100.0/um/x64/kernel32.lib')
PE_READER_SHA256 = '986d394a5efd4a1cf95a9b34780fddc718c1e8e0683b335ed7597e8e3fc6234f'
PE_BASE_SHA256 = '959592721c8926cbcbb36cb8f2c87fba3db65ed1fa5788b0531f419e54308867'
COFF_READER_SHA256 = '1a78ef6232fbb231021dfcfc69e9c17683237b23984844fe65a2cc275181a9a6'
EXPORTS = ('boom_class_loading_attach', 'boom_class_loading_publish', 'boom_class_loading_find')
IMPORTS = ('AcquireSRWLockExclusive', 'AcquireSRWLockShared', 'ReleaseSRWLockExclusive', 'ReleaseSRWLockShared')
SCHEMA = 'class_loading_component_pair_plan_v1'
PERMITTED_PROCESS = None


def require(value, message):
    if not value:
        raise ValueError(message)


def audit_process(event, args):
    if event in ('ctypes.dlopen', 'os.system', 'os.startfile', 'os.exec', 'os.posix_spawn'):
        raise ValueError('This builder forbids native/guest loading or shell launch: ' + event)
    if event == 'subprocess.Popen':
        actual = args[1]
        same = PERMITTED_PROCESS is not None and (
            actual == subprocess.list2cmdline(PERMITTED_PROCESS) if isinstance(actual, str)
            else tuple(map(str, actual)) == PERMITTED_PROCESS)
        require(same and (args[0] is None or str(args[0]).casefold() == PERMITTED_PROCESS[0].casefold()),
                'Only the exact planned ML/LINK command may execute under --execute-root')


sys.addaudithook(audit_process)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


def checked(value):
    require(artifact(value['path']) == value, 'Changed frozen input: ' + value['path'])
    return Path(value['path'])


def ignored(path):
    path = Path(path).resolve()
    require(any(path != base and path.is_relative_to(base) for base in
                (ROOT / '.boom', ROOT / 'target', ROOT / 'dist')), 'Output must be inside a project ignored artifact directory')
    require('"' not in str(path) and '\n' not in str(path) and '\r' not in str(path), 'Output path cannot alter a response-file argument')
    return path


def save(path, value):
    path = ignored(path)
    with path.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
    return artifact(path)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def source_contract(source, abi):
    require(abi['schema'] == 'class_loading_named_registry_abi_v1' and abi['pool']['bytes'] == 128 and
            abi['context']['bytes'] == 32 and tuple(r['name'] for r in abi['exports']) == EXPORTS,
            'Exact original registry ABI and exports')
    text = source.decode('utf-8')
    require(not re.search(r'^\s*(?:INCLUDE|INCLUDELIB)\b', text, re.M | re.I), 'Standalone complete Source has no untracked includes/libraries')
    public = re.findall(r'^PUBLIC (\w+)$', text, re.M)
    imports = re.findall(r'^EXTERN (\w+):PROC$', text, re.M)
    frames = re.findall(r'^(\w+) PROC FRAME$', text, re.M)
    require(tuple(public) == EXPORTS and sorted(imports) == list(IMPORTS) and len(imports) == 4 and
            tuple(frames) == EXPORTS, 'Exactly three public FRAME procedures and four SRW imports')
    require(len(re.findall(r'^END[ \t]*$', text, re.M)) == 1, 'One complete translation unit')
    return dict(public=public, imports=sorted(imports), framed_procedures=frames, FRAME_count=3,
                source_bytes=len(source), source_sha256=hashlib.sha256(source).hexdigest(),
                no_Java_adapter_loading_hooks_or_original_game_claim=True)


def readers(inputs):
    require(checked(inputs['COFF_reader']).name == 'provider-native-artifacts.py' and
            inputs['COFF_reader']['digest']['sha256'] == COFF_READER_SHA256, 'Unchanged complete formal COFF reader')
    require(inputs['PE_reader']['digest']['sha256'] == PE_READER_SHA256 and
            inputs['PE_base_reader']['digest']['sha256'] == PE_BASE_SHA256, 'Exact admitted mature PE engine and base Image Source')
    checked(inputs['PE_base_reader'])
    c = load_module('class_loading_full_COFF_reader', checked(inputs['COFF_reader']))
    e = load_module('class_loading_mature_PE_reader', checked(inputs['PE_reader']))
    require(artifact(e.OLD.__file__) == inputs['PE_base_reader'], 'PE engine transitive Image reader is explicitly bound')
    return c, e


def snapshot(inputs):
    return {name: artifact(row['path']) for name, row in inputs.items()}


def prepare(args):
    output = ignored(args.output)
    require(not output.exists(), 'Use a fresh immutable output directory')
    tools = args.tools_dir.resolve(strict=True)
    inputs = {
        'builder': artifact(__file__), 'core_Source': artifact(SOURCE), 'core_ABI': artifact(ABI),
        'COFF_reader': artifact(COFF_READER), 'PE_reader': artifact(args.pe_reader),
        'PE_base_reader': artifact(args.pe_base_reader), 'assembler': artifact(tools / 'ml64.exe'),
        'linker': artifact(tools / 'link.exe'), 'kernel32_library': artifact(args.kernel32_lib),
        'Python_interpreter': artifact(sys.executable)
    }
    for path in sorted(tools.glob('*.dll'), key=lambda p: p.name.casefold()):
        inputs['tool_DLL/' + path.name] = artifact(path)
    before = snapshot(inputs)
    require(before == inputs, 'Source/tool inputs changed before preparation')
    source = checked(inputs['core_Source']).read_bytes()
    contract = source_contract(source, json.loads(checked(inputs['core_ABI']).read_bytes()))
    readers(inputs)
    output.mkdir(parents=True)
    paths = {name: str(output / filename) for name, filename in dict(
        actual_assembly='actual.asm', canonical_assembly='canonical.asm', actual_object='actual.obj',
        canonical_object='canonical.obj', DLL='class-loading.dll', import_library='class-loading.lib',
        export_object='class-loading.exp', link_response='link.rsp', actual_ML_log='actual-ml.log',
        canonical_ML_log='canonical-ml.log', LINK_log='link.log', pair_checkpoint='machine-pair.json',
        link_checkpoint='component-link.json', PE_checkpoint='physical-checkpoint.json',
        build_receipt='build.json', failure_receipt='first-failure.json').items()}
    for name in ('actual_assembly', 'canonical_assembly'):
        with Path(paths[name]).open('xb') as stream:
            stream.write(source)
        inputs[name] = artifact(paths[name])
    response = [' /NOLOGO', ' /DLL', ' /NOENTRY', ' /NODEFAULTLIB', ' /MACHINE:X64',
                ' /INCREMENTAL:NO', ' /OPT:NOICF', ' /DYNAMICBASE', ' /NXCOMPAT', ' /Brepro',
                ' /OUT:"' + paths['DLL'] + '"', ' /IMPLIB:"' + paths['import_library'] + '"']
    response += [' /EXPORT:' + name for name in EXPORTS]
    response += [' "' + paths['actual_object'] + '"', ' "' + inputs['kernel32_library']['path'] + '"']
    with Path(paths['link_response']).open('x', encoding='utf-8', newline='\n') as stream:
        stream.write('\n'.join(line.lstrip() for line in response) + '\n')
    inputs['link_response'] = artifact(paths['link_response'])
    require(snapshot(inputs) == inputs, 'Source/tool/produced plan inputs changed')
    ml, link = inputs['assembler']['path'], inputs['linker']['path']
    commands = [
        dict(stage='actual_ML', argv=[ml, '/nologo', '/c', '/Fo' + paths['actual_object'], paths['actual_assembly']], log=paths['actual_ML_log']),
        dict(stage='canonical_ML', argv=[ml, '/nologo', '/c', '/Fo' + paths['canonical_object'], paths['canonical_assembly']], log=paths['canonical_ML_log']),
        dict(stage='component_LINK', argv=[link, '@' + paths['link_response']], log=paths['LINK_log'])
    ]
    plan = dict(schema=SCHEMA, prepared=True, output=str(output), source_contract=contract, inputs=inputs,
                inputs_before_after_equal=True, planned_process_counts=dict(ML=2, LINK=1), commands=commands,
                output_paths=paths, executed=False, linked=False, component_Native_executed=False,
                Java_adapter_or_loading_hooks_admitted=False, original_game_started=False)
    return save(output / 'plan.json', plan)


def plan_context(value):
    path = checked(value)
    plan = json.loads(path.read_bytes())
    require(plan['schema'] == SCHEMA and plan['prepared'] and plan['inputs_before_after_equal'] and
            plan['planned_process_counts'] == dict(ML=2, LINK=1) and not plan['executed'] and not plan['linked'],
            'Exact prepared two-ML/one-LINK component plan')
    output = ignored(plan['output'])
    require(path.parent == output and Path(plan['inputs']['builder']['path']).resolve() == Path(__file__).resolve(),
            'Plan/output/current formal driver binding')
    inputs = plan['inputs']
    require(snapshot(inputs) == inputs, 'Every Source/reader/tool input remains frozen')
    require(source_contract(checked(inputs['core_Source']).read_bytes(), json.loads(checked(inputs['core_ABI']).read_bytes())) == plan['source_contract'],
            'Prepared original Source/ABI contract')
    for name in ('actual_assembly', 'canonical_assembly'):
        require(checked(inputs[name]).read_bytes() == checked(inputs['core_Source']).read_bytes(), 'Actual/canonical assembly is the exact formal Source')
    c, e = readers(inputs)
    for path_ in plan['output_paths'].values():
        require(ignored(path_).parent == output, 'All produced artifacts remain in one ignored output directory')
    require(len(plan['commands']) == 3 and [r['stage'] for r in plan['commands']] == ['actual_ML', 'canonical_ML', 'component_LINK'], 'Exact finite process plan')
    p = plan['output_paths']
    expected = [[inputs['assembler']['path'], '/nologo', '/c', '/Fo' + p['actual_object'], p['actual_assembly']],
                [inputs['assembler']['path'], '/nologo', '/c', '/Fo' + p['canonical_object'], p['canonical_assembly']],
                [inputs['linker']['path'], '@' + p['link_response']]]
    require([r['argv'] for r in plan['commands']] == expected, 'Commands cannot escape the pinned ML/LINK plan')
    return plan, c, e


def run(command, output, tools_dir):
    global PERMITTED_PROCESS
    environment = dict(os.environ)
    environment['PATH'] = str(tools_dir) + os.pathsep + environment.get('PATH', '')
    temporary = output / 'tool-temporary'
    temporary.mkdir(exist_ok=True)
    environment['TEMP'] = environment['TMP'] = str(temporary)
    started = time.monotonic()
    PERMITTED_PROCESS = tuple(command['argv'])
    try:
        with Path(command['log']).open('xb') as log:
            result = subprocess.run(command['argv'], cwd=output, env=environment, shell=False,
                                    stdout=log, stderr=subprocess.STDOUT, timeout=240)
    finally:
        PERMITTED_PROCESS = None
    row = dict(stage=command['stage'], argv=command['argv'], exit_code=result.returncode,
               elapsed_seconds=time.monotonic() - started, log=artifact(command['log']))
    return row


def pair(plan, c, e):
    p = plan['output_paths']
    actual, canonical = c.normalized_coff(p['actual_object']), c.normalized_coff(p['canonical_object'])
    require(actual == canonical, 'Complete actual/canonical nondebug COFF bytes/flags/symbol auxiliaries/typed relocations/unwind differ')
    require(actual['sections']['.pdata']['size'] == 36 and actual['sections']['.pdata']['relocations'] == 9,
            'Exactly three complete AMD64 FRAME records')
    obj = e.COFF(p['actual_object'])
    try:
        imports = sorted({s[0] for s in obj.symbols.values() if s[2] == 0 and s[4] == 2})
        require(sorted(obj.public) == sorted(EXPORTS) and imports == list(IMPORTS), 'Actual COFF exact three public/four SRW external symbols')
        relocation_kinds = {}
        for section in obj.sections.values():
            if section['name'] == '.debug$S':
                continue
            kinds = {}
            for _, kind, _, _ in obj.relocations(section):
                kinds[str(kind)] = kinds.get(str(kind), 0) + 1
            relocation_kinds[section['name']] = kinds
    finally:
        obj.close()
    return dict(verified=True, actual_object=artifact(p['actual_object']), canonical_object=artifact(p['canonical_object']),
                exports=sorted(EXPORTS), imports=list(IMPORTS), normalized=actual,
                normalized_sha256=hashlib.sha256(json.dumps(actual, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                typed_relocation_kinds=relocation_kinds, FRAME_count=3,
                complete_nondebug_bytes_flags_symbols_auxiliary_relocations_unwind_equal=True)


def materialize(plan, e, pair_row):
    p = plan['output_paths']
    raw = Path(p['DLL']).read_bytes()
    image = e.PE(raw)
    require(set(image.exports) == set(EXPORTS) and set(image.iats) == set(IMPORTS) and len(image.frames) == 3,
            'Actual DLL exactly three exports/four named IAT entries/three runtime functions')
    import_rows = []
    directory, directory_size = image.directories[1]
    require(directory and directory_size >= 40, 'Complete actual DLL import directory')
    def text(rva):
        offset = image.offset(rva)
        end = raw.find(b'\0', offset, offset + 512)
        require(end >= offset, 'Bounded terminated actual DLL import string')
        return raw[offset:end].decode('ascii')
    terminated = False
    for at in range(directory, directory + directory_size - 19, 20):
        original, stamp, forwarder, name, first = struct.unpack('<5I', image.at(at, 20))
        if not any((original, stamp, forwarder, name, first)):
            terminated = True
            break
        require(name and first and text(name).casefold() == 'kernel32.dll', 'Only the pinned kernel32 import library supplies DLL imports')
        lookup = original or first
        for index in range(17):
            value = struct.unpack('<Q', image.at(lookup + index * 8, 8))[0]
            if not value:
                break
            require(index < 16 and value >> 63 == 0, 'No extra or ordinal-only hidden DLL imports')
            symbol = text(value + 2)
            require(symbol in IMPORTS and image.iats[symbol] == first + index * 8, 'Every actual named import agrees with the exact IAT')
            import_rows.append(dict(DLL=text(name), symbol=symbol, IAT_RVA=first + index * 8))
    require(terminated and sorted(r['symbol'] for r in import_rows) == list(IMPORTS), 'Complete terminated exact four-symbol import table')
    known, pending = {}, []
    proof = e.materialize(image, p['actual_object'], 'class-loading-registry', known, pending)
    require(proof['verified'] and proof['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'] and
            proof['runtime_function_count'] == 3 and proof['public_anchors'] == 3 and
            proof['external_symbols'] == list(IMPORTS) and not pending, 'One complete actual object materializes in the actual DLL')
    permissions = []
    for name, base in proof['section_bases'].items():
        section = pair_row['normalized']['sections'][name]
        if not section['size']:
            continue
        area = image.virtual_section(base, section['size'])
        source_flags, actual_flags = section['flags'], area['flags']
        for mask in (0x20000000, 0x40000000, 0x80000000):
            require(bool(source_flags & mask) == bool(actual_flags & mask), 'Object read/write/execute permissions equal mapped DLL: ' + name)
        permissions.append(dict(section=name, rva=base, bytes=section['size'], source_flags=source_flags,
                                actual_PE_section=area['name'], actual_PE_flags=actual_flags))
    pdata_rva, pdata_size = image.directories[3]
    require(pdata_size == pair_row['normalized']['sections']['.pdata']['size'] == 36,
            'All actual exception-table bytes belong to the three Source FRAME records')
    area = image.virtual_section(pdata_rva, pdata_size)
    flags = pair_row['normalized']['sections']['.pdata']['flags']
    require(all(bool(flags & mask) == bool(area['flags'] & mask) for mask in (0x20000000, 0x40000000, 0x80000000)),
            'Exact exception-table read/write/execute permissions')
    permissions.append(dict(section='.pdata', rva=pdata_rva, bytes=pdata_size, source_flags=flags,
                            actual_PE_section=area['name'], actual_PE_flags=area['flags']))
    require(not any(s['flags'] & 0x20000000 and s['flags'] & 0x80000000 for s in image.sections), 'Actual component DLL has no writable executable section')
    require(set(tuple(r) for r in proof['runtime_functions']) == set(image.frames), 'Every actual runtime function belongs to the complete source object')
    return dict(verified=True, DLL=artifact(p['DLL']), materialized_objects=1, materialization=proof,
                section_permissions=permissions, known_definitions=known, pending_named_targets=pending,
                actual_exports=image.exports, actual_IAT=image.iats, complete_import_table=import_rows,
                actual_runtime_functions=image.frames, complete_pdata_nine_typed_relocations_exact=True,
                Native_DLL_loaded=False, Java_adapter_or_loading_hooks_admitted=False, original_game_started=False)


def execute_or_verify(plan_ref, execute):
    plan, c, e = plan_context(plan_ref)
    output, p = Path(plan['output']), plan['output_paths']
    require(not Path(p['build_receipt']).exists(), 'Completed build receipt is immutable; verify its refs or choose a separate read-only review')
    processes = []
    stage = 'before_machine_pair'
    try:
        if execute:
            require(not any(Path(p[key]).exists() for key in ('actual_object', 'canonical_object', 'DLL', 'pair_checkpoint', 'link_checkpoint')),
                    'Never overwrite or rerun an already attempted component pair/LINK; retain its checkpoints')
            for command in plan['commands'][:2]:
                processes.append(run(command, output, Path(plan['inputs']['assembler']['path']).parent))
                require(processes[-1]['exit_code'] == 0, 'Natural nonzero ML exit; retained log: ' + command['log'])
            require(snapshot(plan['inputs']) == plan['inputs'], 'Tool/Source inputs changed during the two ML invocations')
            machine = pair(plan, c, e)
            pair_ref = save(p['pair_checkpoint'], dict(plan=plan_ref, inputs=plan['inputs'], inputs_before_after_equal=True,
                                                      processes=processes, **machine))
            stage = 'before_component_LINK'
            processes.append(run(plan['commands'][2], output, Path(plan['inputs']['linker']['path']).parent))
            require(processes[-1]['exit_code'] == 0, 'Natural nonzero LINK exit; retained log: ' + plan['commands'][2]['log'])
            require(snapshot(plan['inputs']) == plan['inputs'], 'Tool/Source inputs changed during the unique LINK')
            link_ref = save(p['link_checkpoint'], dict(verified=True, plan=plan_ref, pair=pair_ref, DLL=artifact(p['DLL']),
                                                      LINK_count=1, natural_link_exit=0, process=processes[-1],
                                                      inputs=plan['inputs'], inputs_before_after_equal=True))
        else:
            pair_ref, link_ref = artifact(p['pair_checkpoint']), artifact(p['link_checkpoint'])
            stored_pair, stored_link = json.loads(checked(pair_ref).read_bytes()), json.loads(checked(link_ref).read_bytes())
            require(stored_pair['verified'] and stored_pair['plan'] == stored_link['plan'] == plan_ref and
                    stored_pair['inputs'] == stored_link['inputs'] == plan['inputs'] and stored_link['pair'] == pair_ref and
                    stored_pair['inputs_before_after_equal'] and stored_link['inputs_before_after_equal'] and
                    stored_link['LINK_count'] == 1 and stored_link['natural_link_exit'] == 0,
                    'Existing real machine/LINK checkpoints remain bound to this exact immutable plan')
            for key in ('actual_object', 'canonical_object'):
                checked(stored_pair[key])
            checked(stored_link['DLL'])
            machine = pair(plan, c, e)
            require(all(machine[k] == stored_pair[k] for k in machine), 'Stored full machine-pair evidence equals actual inputs')
            processes = stored_pair['processes'] + [stored_link['process']]
        stage = 'actual_component_PE_materialization'
        validation_inputs = dict(plan['inputs'], actual_object=machine['actual_object'], canonical_object=machine['canonical_object'],
                                 DLL=artifact(p['DLL']), pair_checkpoint=pair_ref, link_checkpoint=link_ref)
        require(snapshot(validation_inputs) == validation_inputs, 'Frozen complete component validation input set')
        if Path(p['PE_checkpoint']).exists():
            pe_ref = artifact(p['PE_checkpoint'])
            physical = json.loads(checked(pe_ref).read_bytes())
            require(physical['plan'] == plan_ref and physical['inputs'] == validation_inputs and physical['inputs_before_after_equal'] and
                    physical['verified'] and physical['materialized_objects'] == 1 and not physical['pending_named_targets'],
                    'Reuse only completed exact-input one-object physical checkpoint')
        else:
            physical = materialize(plan, e, machine)
            require(snapshot(validation_inputs) == validation_inputs, 'Complete input hashes equal after actual PE audit')
            pe_ref = save(p['PE_checkpoint'], dict(plan=plan_ref, inputs=validation_inputs, inputs_before_after_equal=True, **physical))
        require(snapshot(validation_inputs) == validation_inputs, 'Final Source/tool/COFF/DLL closure')
        report = dict(schema='class_loading_component_build_v1', verified=True, plan=plan_ref, source=plan['inputs']['core_Source'],
                      ABI=plan['inputs']['core_ABI'], object_pair=pair_ref, link_checkpoint=link_ref, physical_checkpoint=pe_ref,
                      DLL=validation_inputs['DLL'], actual_object=machine['actual_object'], canonical_object=machine['canonical_object'],
                      process_counts=dict(ML=2, LINK=1), processes=processes, inputs=validation_inputs, inputs_before_after_equal=True,
                      complete_actual_canonical_nondebug_COFF=True, actual_DLL_object_materialization=True,
                      exports=sorted(EXPORTS), imports=list(IMPORTS), FRAME_count=3, materialized_objects=1,
                      component_Native_executed=False, Java_adapter_or_loading_hooks_admitted=False,
                      original_game_started=False, findings=[])
        return save(p['build_receipt'], report)
    except BaseException as error:
        if not Path(p['failure_receipt']).exists():
            save(p['failure_receipt'], dict(verified=False, plan=plan_ref, failed_stage=stage, error=repr(error),
                                          traceback=traceback.format_exc(), completed_processes=processes,
                                          existing_artifacts={key: artifact(path) for key, path in p.items() if Path(path).is_file()},
                                          initial_inputs=plan['inputs'], final_inputs=snapshot(plan['inputs']),
                                          component_Native_executed=False, original_game_started=False))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    where = parser.add_mutually_exclusive_group(required=True)
    where.add_argument('--output', type=Path)
    where.add_argument('--plan', type=Path)
    parser.add_argument('--plan-sha256')
    parser.add_argument('--tools-dir', type=Path, default=TOOLS)
    parser.add_argument('--kernel32-lib', '--sdk-kernel32-lib', type=Path, default=SDK)
    parser.add_argument('--pe-reader', type=Path)
    parser.add_argument('--pe-base-reader', type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--execute-root', action='store_true')
    mode.add_argument('--verify-existing', action='store_true')
    args = parser.parse_args()
    if args.output:
        require(args.pe_reader and args.pe_base_reader and not args.plan_sha256 and not args.verify_existing,
                'Preparation requires explicit admitted PE reader/base paths; no existing-plan-only options')
        plan_ref = prepare(args)
    else:
        require(args.plan_sha256 and not args.pe_reader and not args.pe_base_reader, 'Existing plan requires its SHA256 and already-bound reader paths')
        plan_ref = artifact(args.plan)
        require(plan_ref['digest']['sha256'] == args.plan_sha256.lower(), 'Exact immutable plan SHA256')
        plan_context(plan_ref)
    result = execute_or_verify(plan_ref, args.execute_root) if args.execute_root or args.verify_existing else plan_ref
    print(json.dumps(dict(result=result, executed_root_tools=args.execute_root, component_Native_executed=False, original_game_started=False)))


if __name__ == '__main__':
    main()
