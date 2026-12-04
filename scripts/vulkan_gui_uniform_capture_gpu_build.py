"""Plan or explicitly link ten existing ASM objects for capture-to-GPU tests.

No assembler, native fixture or GPU is invoked here. The two original machine
receipts and their complete advertised input closures remain independent inputs;
the fresh DLL receives its own complete COFF-to-PE materialization receipt.
"""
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
import vulkan_gui_uniform_capture_build as B

S, C = B.S, B.C
SCHEMA = 'vulkan_gui_uniform_capture_gpu_machine_v1'
PLAN_SCHEMA = 'vulkan_gui_uniform_capture_gpu_plan_v1'
CAPTURE = ROOT / '.boom/vulkan-gui-uniform-capture-v727-a/machine-c/verification.json'
GUI = ROOT / '.boom/vulkan-gui-pipeline-runtime-v691-a/machine-g/verification.json'
ROLES = ('capture', 'matrix', 'color', 'presence', 'thread', 'writer', 'gui', 'lower', 'window', 'upload')
RUNTIME_SHA = '572f28fac6ccf9851eca128929698c8d60c55d8b102972041f7f89a8dba05a26'
RUNTIME_LIB_SHA = 'ed18922b208176db0ca95c8983338a3746c372d40b21b64bf42bf345cf57eb80'
DLLS = {'boom-runtime.dll', 'kernel32.dll', 'user32.dll'}


def refs(values):
    """Reject conflicting aliases before coalescing identical absolute paths."""
    result = {}
    for ref in values:
        S.checked(ref)
        key = str(Path(ref['path']).resolve()).casefold()
        S.need(key not in result or result[key] == ref, 'Conflicting full parent input reference')
        result[key] = ref
    return list(result.values())


def read(ref):
    return json.loads(S.checked(ref).read_bytes())


def symbols(e, ref):
    obj = e.COFF(S.checked(ref))
    try:
        return set(obj.public), {row[0] for row in obj.symbols.values() if row[2] == 0 and row[4] == 2}
    finally:
        obj.close()


def source_context(capture_ref, gui_ref):
    capture, gui = read(capture_ref), read(gui_ref)
    S.need(capture['schema'] == 'vulkan_gui_uniform_capture_machine_v1' and capture['verified'] and
        capture['complete_actual_canonical_COFF'] and capture['all_six_actual_objects_materialized'] and
        capture['inputs_before_after_equal'], 'Real six-object capture machine authority')
    S.need(gui['verified'] and gui['complete_COFF_pair_equal'] and gui['inputs_before_after_equal'],
        'Real original GUI machine pair authority')
    cp, gp = read(capture['plan']), read(capture['physical_checkpoint'])
    pair = read(capture['object_pair'])
    S.need(cp['source_verification'] == capture['source_verification'] and gp['verified'] and gp['DLL'] == capture['DLL'] and
        gp['all_six_actual_objects_materialized'] and pair['verified'] and pair['whole_nondebug_COFF_equal'],
        'Capture Source/paired-object/full actual-DLL proof joins')
    S.validate(capture['source_verification'])
    capture_source = read(capture['source_verification'])
    gui_source = read(gui['source_verification'])
    S.need(gui_source['verified'] and gui_source['Source_only'] and gui_source['abi'] == gui['abi'], 'Unchanged actual GUI Source ABI')
    units = [dict(role=row['role'], object=row['object'], assembly=row['assembly']) for row in capture['units']]
    S.need([row['role'] for row in units] == list(ROLES[:6]) and len({row['object']['path'].casefold() for row in units}) == 6,
        'Six distinct real capture objects')
    S.need(pair['actual_object'] == units[0]['object'] and units[0]['assembly'] == capture_source['assembly'], 'Exact current capture Code object')
    physical = {row['role']: row['object'] for row in gp['units']}
    S.need(physical == {row['role']: row['object'] for row in units}, 'Every original capture object belongs to its full physical proof')
    [actual] = [row for row in gui['units'] if row['mode'] == 'actual']
    [canonical] = [row for row in gui['units'] if row['mode'] == 'canonical']
    S.need(actual['assembly']['digest'] == gui_source['assembly']['digest'] and
        canonical['assembly']['digest'] == gui_source['canonical_assembly']['digest'], 'Actual/canonical GUI sources are unchanged')
    units.append(dict(role='gui', object=actual['object'], assembly=actual['assembly']))
    lower, window, writer, upload = gui['reused_objects']
    S.need(writer == units[5]['object'], '667 writer is the exact shared Ref and is linked only once')
    units.extend(dict(role=role, object=obj) for role, obj in (('lower', lower), ('window', window), ('upload', upload)))
    S.need(tuple(row['role'] for row in units) == ROLES and len({row['object']['path'].casefold() for row in units}) == 10,
        'Exactly ten unique actual objects; no duplicate writer or fixture')
    original_command_ref = S.artifact(Path(gui_ref['path']).parent / 'link-command.json')
    command = read(original_command_ref)
    S.need(command[0] == str(C.TOOLS / 'link.exe'), 'Original installed LINK identity')
    command_objects = [str(Path(value).resolve()).casefold() for value in command[1:] if value.lower().endswith('.obj')]
    S.need(command_objects == [row['path'].casefold() for row in [actual['object'], *gui['reused_objects']]], 'Original GUI LINK used these exact five objects')
    old_exports = {value.split(':', 1)[1] for value in command if value.startswith('/EXPORT:')}
    S.need(len(old_exports) == 26 and all(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name) for name in old_exports), 'Finite original GUI export policy')
    exports = sorted(old_exports | set(capture['exports']))
    S.need(len(capture['exports']) == 27 and len(exports) == 49, 'Exact49 original GUI/capture exports with shared writer deduplication')
    libraries = [S.artifact(value) for value in command[1:] if value.lower().endswith('.lib')]
    S.need([Path(ref['path']).name.casefold() for ref in libraries] == ['kernel32.lib', 'user32.lib'], 'Original SDK import libraries')
    runtime_lib = next(ref for ref in cp['inputs'] if Path(ref['path']).name == 'boom-runtime.lib')
    S.need(capture['runtime_DLL']['digest']['sha256'] == RUNTIME_SHA and runtime_lib['digest']['sha256'] == RUNTIME_LIB_SHA,
        'Exact real ASM runtime DLL/import-library pair')
    libraries.append(runtime_lib)
    input_refs = [capture_ref, gui_ref, capture['plan'], capture['source_verification'], capture['object_pair'],
        capture['physical_checkpoint'], capture['DLL'], capture['runtime_DLL'], gui['source_verification'], gui['DLL'],
        gui['reused_machine'], original_command_ref, actual['object'], canonical['object'], actual['assembly'], canonical['assembly'],
        *capture['inputs'], *gui['inputs'], *capture_source['inputs'], *gui_source['inputs'], *libraries,
        *cp['readers'].values(), S.artifact(__file__), S.artifact(B.__file__), S.artifact(C.__file__), S.artifact(sys.executable)]
    for row in units:
        input_refs.append(row['object'])
        if 'assembly' in row: input_refs.append(row['assembly'])
    # Old component receipts include historical Native-test/document inputs.
    # Bind their immutable receipts and exact actual object/assembly identity;
    # the current live Source closure is replayed by S.validate above. This is
    # deliberately not a claim to replay every historical child input hash.
    for row in capture['units']:
        if 'machine' in row:
            input_refs.append(row['machine']); child = read(row['machine'])
            child_source = read(child['source_verification'])
            if row['role'] == 'writer':
                [old] = [unit for unit in child['units'] if unit['mode'] == 'actual']
                child_object = old['object']
            else:
                child_object = child['actual_object']
            S.need(child_object == row['object'] and child_source['assembly']['digest'] == row['assembly']['digest'],
                'Historical component receipt joins exact actual object and unchanged full assembly')
            input_refs.append(child['source_verification'])
    return dict(capture=capture, gui=gui, units=units, exports=exports, libraries=libraries,
        readers=cp['readers'], inputs=refs(input_refs), gui_actual=actual, gui_canonical=canonical)


def command(out, linker):
    return dict(stage='capture_GPU_composition_LINK', argv=[linker, '@' + str(out / 'link.rsp')], log=str(out / 'link.log'))


def response(out, context):
    quote = lambda value: '"' + str(Path(value).resolve()) + '"'
    flags = ['/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64', '/INCREMENTAL:NO', '/OPT:NOICF',
             '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/OUT:' + quote(out / 'vulkan-gui-uniform-capture-gpu.dll'),
             '/IMPLIB:' + quote(out / 'vulkan-gui-uniform-capture-gpu.lib')]
    return '\n'.join([*flags, *('/EXPORT:' + name for name in context['exports']),
        *(quote(row['object']['path']) for row in context['units']), *(quote(ref['path']) for ref in context['libraries'])]) + '\n'


def prepare(args):
    out = C.ignored(args.output); S.need(not out.exists(), 'Fresh immutable ignored composition output')
    capture_ref, gui_ref = S.artifact(args.capture_machine), S.artifact(args.gui_machine)
    context = source_context(capture_ref, gui_ref)
    c, e = C.readers(context['readers'])
    S.need(c.normalized_coff(context['gui_actual']['object']['path']) == c.normalized_coff(context['gui_canonical']['object']['path']),
        'Replayed complete current GUI COFF pair, not a substituted DLL')
    public, imports = set(), set()
    for row in context['units']:
        defined, undefined = symbols(e, row['object'])
        S.need(not public & defined, 'No duplicate actual COFF definitions')
        public |= defined; imports |= undefined
    imports = sorted(imports - public)
    S.need(len(imports) == 29 and len([name for name in imports if name.startswith('boom_')]) == 7,
        'Exactly22 original Win32 and7 real runtime import symbols')
    S.need(set(context['exports']) <= public, 'Every requested export has one actual definition')
    S.need(set(e.PE(S.checked(context['gui']['DLL']).read_bytes()).exports) ==
        set(context['exports']) - (set(context['capture']['exports']) - {'boom_ui_uniform_input_size_v1',
            'boom_ui_uniform_snapshot_acquire_v1', 'boom_ui_uniform_snapshot_size_v1', 'boom_ui_uniform_snapshot_write_v1'}),
        'Original GUI export policy also matches its actual existing DLL')
    out.mkdir(parents=True)
    rsp = S.save(out / 'link.rsp', response(out, context))
    linker = S.artifact(C.TOOLS / 'link.exe')
    inputs = refs([*context['inputs'], linker, rsp])
    for dll in sorted(C.TOOLS.glob('*.dll')): inputs = refs([*inputs, S.artifact(dll)])
    return S.save(out / 'plan.json', dict(schema=PLAN_SCHEMA, verified=True, output=str(out), capture_machine=capture_ref,
        gui_machine=gui_ref, runtime_DLL=context['capture']['runtime_DLL'], units=context['units'], exports=context['exports'], imports=imports,
        readers=context['readers'], libraries=context['libraries'], link_response=rsp, command=command(out, linker['path']),
        inputs=inputs, inputs_before_after_equal=True, historical_component_input_closure_replayed=False,
        provenance_scope='Immutable component receipts/exact objects and assembly; current capture and GUI live Source inputs replayed; historical child Native-test/document inputs not reverified',
        ML=0, LINK_planned=1, Native_GPU_executed=False, full_game_ready=False))


def physical(plan, e):
    dll = Path(plan['output']) / 'vulkan-gui-uniform-capture-gpu.dll'
    image = e.PE(dll.read_bytes())
    S.need(set(image.exports) == set(plan['exports']) and set(image.iats) == set(plan['imports']) and len(image.frames) == 87,
        'Exact49 exports/29 imports/87 actual frames in the fresh DLL')
    raw = dll.read_bytes()
    def string(rva):
        at = image.offset(rva); end = raw.find(b'\0', at, at + 256)
        S.need(end >= at, 'Bounded actual imported DLL/symbol name'); return raw[at:end].decode('ascii')
    directory, size = image.directories[1]; modules = []; named_imports = {}; terminated = False
    for at in range(directory, directory + size - 19, 20):
        lookup, stamp, forwarder, name, first = struct.unpack('<5I', image.at(at, 20))
        if not any((lookup, stamp, forwarder, name, first)):
            terminated = True; break
        module = string(name).casefold(); S.need(module in DLLS and module not in modules and stamp == forwarder == 0, 'Exact unique allowed DLL descriptor')
        modules.append(module)
        for index in range(30):
            target = struct.unpack('<Q', image.at((lookup or first) + index * 8, 8))[0]
            if not target: break
            S.need(index < 29 and not target >> 63, 'Bounded named imports, no ordinals')
            symbol = string(target + 2)
            S.need(symbol not in named_imports and symbol in image.iats and image.iats[symbol] == first + index * 8,
                'Every exact symbol joins its actual IAT slot')
            S.need(symbol.startswith('boom_') == (module == 'boom-runtime.dll'), 'Runtime and Win32 import ownership')
            named_imports[symbol] = dict(DLL=module, IAT_RVA=first + index * 8)
        else: raise ValueError('Unterminated import lookup')
    S.need(terminated and set(modules) == DLLS and set(named_imports) == set(plan['imports']), 'Entire three-DLL/29-IAT closure')
    known, pending, units = {}, [], []
    for row in plan['units']:
        material = e.materialize(image, S.checked(row['object']), row['role'], known, pending)
        S.need(material['verified'] and material['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'], 'Whole source-bound actual object ' + row['role'])
        units.append(dict(role=row['role'], object=row['object'], materialization=material))
    S.need(all(name in known and known[name] == address for name, address, _ in pending), 'All deferred cross-object named targets resolve exactly')
    S.need(len(units) == 10 and set(tuple(frame) for unit in units for frame in unit['materialization']['runtime_functions']) == set(image.frames),
        'Every complete typed frame belongs to these ten actual objects')
    for row in units:
        obj = e.COFF(S.checked(row['object']))
        try:
            for section in obj.sections.values():
                if not section['size'] or section['name'].startswith('.debug') or section['name'] == '.pdata': continue
                base = row['materialization']['section_bases'][section['name']]
                area = image.virtual_section(base, section['size'])
                S.need(all(bool(section['flags'] & bit) == bool(area['flags'] & bit) for bit in (0x20000000, 0x40000000, 0x80000000)), 'Exact complete object section R/W/X')
        finally: obj.close()
    pdata, count = image.directories[3]
    S.need(count == 87 * 12 and image.at(pdata, count) == b''.join(struct.pack('<3I', *frame) for frame in image.frames), 'All1044 actual typed pdata bytes')
    area = image.virtual_section(pdata, count)
    S.need(area['flags'] & 0x40000000 and not area['flags'] & 0xa0000000 and
        not any(section['flags'] & 0x20000000 and section['flags'] & 0x80000000 for section in image.sections), 'Read-only pdata and no WX')
    return dict(verified=True, DLL=S.artifact(dll), units=units, all_ten_actual_objects_materialized=True,
        exports=image.exports, imports=image.iats, frames=image.frames, imported_DLLs=modules,
        named_import_ownership=named_imports, pending_named_targets_resolved=len(pending), complete_pdata_bytes=count)


def execute(plan_ref):
    plan = read(plan_ref); S.need(plan['schema'] == PLAN_SCHEMA and plan['verified'] and plan['ML'] == 0, 'Exact zero-ML composition plan')
    out = C.ignored(plan['output']); S.need(S.checked(plan_ref).parent == out, 'Plan belongs to its isolated output')
    context = source_context(plan['capture_machine'], plan['gui_machine'])
    S.need(plan['units'] == context['units'] and plan['exports'] == context['exports'] and plan['libraries'] == context['libraries'] and
        plan['runtime_DLL'] == context['capture']['runtime_DLL'] and plan['readers'] == context['readers'], 'All current parent joins replay before unique LINK')
    S.need(S.artifact(__file__) in plan['inputs'] and S.checked(plan['link_response']) == out / 'link.rsp' and
        (out / 'link.rsp').read_text() == response(out, context) and
        plan['command'] == command(out, str(C.TOOLS / 'link.exe')), 'Exact builder, response and only planned LINK argv')
    for ref in plan['inputs']: S.checked(ref)
    S.need(not any((out / name).exists() for name in ('link.log', 'verification.json', 'vulkan-gui-uniform-capture-gpu.dll')), 'Never repeat an attempted cohort')
    processes = []
    try:
        process = C.run(plan['command'], out, C.TOOLS); processes.append(process)
        S.save(out / 'LINK-process.json', process); S.need(process['exit_code'] == 0, 'Natural unique LINK failure retained')
        _, e = C.readers(plan['readers'])
        checkpoint = S.save(out / 'physical-checkpoint.json', physical(plan, e))
        copy = out / 'boom-runtime.dll'; copy.write_bytes(S.checked(plan['runtime_DLL']).read_bytes())
        S.need(S.artifact(copy)['digest'] == plan['runtime_DLL']['digest'], 'Exact local runtime dependency copy')
        for ref in plan['inputs']: S.checked(ref)
        return S.save(out / 'verification.json', dict(schema=SCHEMA, verified=True, plan=plan_ref,
            capture_machine=plan['capture_machine'], gui_machine=plan['gui_machine'],
            DLL=S.artifact(out / 'vulkan-gui-uniform-capture-gpu.dll'), runtime_DLL=plan['runtime_DLL'], runtime_copy=S.artifact(copy),
            units=plan['units'], exports=plan['exports'], imports=plan['imports'], physical_checkpoint=checkpoint,
            inputs=plan['inputs'], inputs_before_after_equal=True, processes=processes, ML=0, LINK=1,
            historical_component_input_closure_replayed=False, provenance_scope=plan['provenance_scope'],
            Native_GPU_executed=False, full_game_ready=False))
    except BaseException as error:
        S.save(out / 'first-failure.json', dict(verified=False, plan=plan_ref, error=repr(error), traceback=traceback.format_exc(), processes=processes))
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    location = parser.add_mutually_exclusive_group(required=True)
    location.add_argument('--output', type=Path)
    location.add_argument('--plan', type=Path)
    parser.add_argument('--capture-machine', type=Path, default=CAPTURE)
    parser.add_argument('--gui-machine', type=Path, default=GUI)
    parser.add_argument('--execute-root', action='store_true')
    args = parser.parse_args()
    if args.plan:
        S.need(args.execute_root, 'Existing plan requires explicit unique LINK execution')
        result = execute(S.artifact(args.plan))
    else:
        result = prepare(args)
        if args.execute_root: result = execute(result)
    print(json.dumps(result), flush=True)
