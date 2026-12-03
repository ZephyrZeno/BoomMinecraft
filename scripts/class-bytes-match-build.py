"""Prepare or explicitly build the assembly Class-byte recognizer component."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    spec.loader.exec_module(result)
    return result

S = module('class_bytes_build_Source', ROOT / 'scripts/class-bytes-match-source.py')
C = module('class_bytes_build_machine_tools', ROOT / 'scripts/class-loading-build.py')
EXPORT = 'boom_class_bytes_match'
RUNTIME_SHA = '572f28fac6ccf9851eca128929698c8d60c55d8b102972041f7f89a8dba05a26'


def snapshot(inputs):
    return {name: S.artifact(value['path']) for name, value in inputs.items()}


def source(ref):
    proof = json.loads(S.checked(ref).read_bytes())
    S.require(proof['verified'] and proof['Source_only'] and not proof['native_method_admitted']
        and not proof['definition_or_loading_executed'], 'Source recognition proof only')
    for value in proof['inputs']:
        S.checked(value)
    text = S.checked(proof['assembly']).read_text(encoding='utf-8')
    S.require(text == 'option casemap:none\n' + S.KERNEL.read_text(encoding='utf-8') + '\nEND\n',
        'Complete current Source assembly equality')
    book = json.loads(S.checked(proof['book']).read_bytes())
    for name in ('rows', 'blob'):
        S.checked(book[name])
    S.require(book['Source_only'] and not book['original_classes_defined'] and book['coverage'] == [0,0,0],
        'Recognition book cannot admit definition or loaded coverage')
    return proof


def response(out, inputs):
    lines = ['/NOLOGO', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/MACHINE:X64', '/INCREMENTAL:NO',
        '/OPT:NOICF', '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO', '/EXPORT:' + EXPORT,
        '/OUT:"' + str(out / 'class-bytes-match.dll') + '"',
        '/IMPLIB:"' + str(out / 'class-bytes-match.lib') + '"',
        '"' + str(out / 'actual.obj') + '"', '"' + inputs['runtime_import_library']['path'] + '"']
    return '\n'.join(lines)+'\n'


def commands(out, inputs):
    rows = [dict(stage=mode+'_ML', argv=[inputs['assembler']['path'], '/nologo', '/c',
        '/Fo'+str(out / (mode+'.obj')), str(out / (mode+'.asm'))], log=str(out / (mode+'.log')))
        for mode in ('actual', 'canonical')]
    rows.append(dict(stage='component_LINK', argv=[inputs['linker']['path'], '@'+str(out/'link.rsp')],
        log=str(out/'link.log')))
    return rows


def context(plan_ref):
    plan = json.loads(S.checked(plan_ref).read_bytes())
    S.require(plan['schema'] == 'class_bytes_match_component_plan_v1' and plan['verified'] is True
        and plan['process_counts'] == dict(ML=2,LINK=1)
        and plan['original_class_definition_admitted'] is False
        and plan['Native_or_game_executed'] is False, 'Exact recognition machine-plan scope')
    out = C.ignored(plan['output'])
    inputs = plan['inputs']
    S.require(S.checked(plan_ref) == out/'plan.json' and snapshot(inputs) == inputs
        and inputs['builder'] == S.artifact(__file__)
        and inputs['Source_API'] == S.artifact(S.__file__)
        and inputs['machine_tools'] == S.artifact(C.__file__), 'Exact current builder and immutable plan inputs')
    for name, filename in (('assembler','ml64.exe'),('linker','link.exe')):
        S.require(inputs[name] == S.artifact(C.TOOLS/filename), 'Only the bound installed native build tools')
    runtime = json.loads(S.checked(inputs['runtime_metadata']).read_bytes())
    S.require(inputs['runtime_DLL']['digest']['sha256'] == runtime['sha256'] == RUNTIME_SHA,
        'Execution uses the same admitted assembly runtime')
    for name in ('heap.asm','arrays.asm'):
        key = 'runtime_Source/' + name
        S.require(inputs[key] == S.artifact(ROOT/'native/runtime'/name)
            and runtime['sources']['native/runtime/'+name] == inputs[key]['digest']['sha256'],
            'Execution retains actual heap/array helper Source identity')
    S.require(plan['DLL'] == str(out/'class-bytes-match.dll')
        and plan['commands'] == commands(out, inputs)
        and S.checked(inputs['link_response']) == out/'link.rsp'
        and (out/'link.rsp').read_text(encoding='utf-8') == response(out, inputs),
        'Exact derived two-ML/one-LINK arguments and response; no extra process or output')
    proof = source(inputs['source_verification'])
    for mode in ('actual','canonical'):
        S.require((out/(mode+'.asm')).read_bytes() == S.checked(proof['assembly']).read_bytes(),
            'Every actual assembly input equals the admitted full Source')
    return plan


def prepare(args):
    out = C.ignored(args.output)
    S.require(not out.exists(), 'Fresh ignored machine output')
    source_ref = S.artifact(args.source_verification)
    proof = source(source_ref)
    runtime = args.runtime_dir.resolve(strict=True)
    runtime_meta = runtime / 'runtime.json'
    manifest = json.loads(runtime_meta.read_bytes())
    inputs = dict(builder=S.artifact(__file__), Source_API=S.artifact(S.__file__),
        machine_tools=S.artifact(C.__file__), COFF_reader=S.artifact(C.COFF_READER),
        PE_reader=S.artifact(args.pe_reader), PE_base_reader=S.artifact(args.pe_base_reader),
        source_verification=source_ref, assembly=proof['assembly'], book=proof['book'],
        runtime_DLL=S.artifact(runtime / 'boom-runtime.dll'),
        runtime_import_library=S.artifact(runtime / 'boom-runtime.lib'), runtime_metadata=S.artifact(runtime_meta),
        assembler=S.artifact(C.TOOLS / 'ml64.exe'), linker=S.artifact(C.TOOLS / 'link.exe'),
        Python_interpreter=S.artifact(sys.executable))
    book = json.loads(S.checked(proof['book']).read_bytes())
    inputs.update(book_rows=book['rows'], book_blob=book['blob'])
    for path in C.TOOLS.glob('*.dll'):
        inputs['tool_DLL/' + path.name] = S.artifact(path)
    for index, value in enumerate(proof['inputs']):
        inputs['Source/' + str(index)] = value
    for name in ('heap.asm', 'arrays.asm'):
        value = S.artifact(ROOT / 'native/runtime' / name)
        S.require(manifest['sources']['native/runtime/' + name] == value['digest']['sha256'],
            'Actual runtime helper Source is unchanged')
        inputs['runtime_Source/' + name] = value
    S.require(inputs['runtime_DLL']['digest']['sha256'] == manifest['sha256'] == RUNTIME_SHA,
        'Exact current assembly runtime dependency')
    c, e = C.readers(inputs)
    S.require('boom_heap_contains' in e.PE(S.checked(inputs['runtime_DLL']).read_bytes()).exports,
        'Real dependency exports the heap validator')
    S.require(snapshot(inputs) == inputs, 'All preparation inputs stable')
    out.mkdir(parents=True)
    asm = S.checked(proof['assembly']).read_bytes()
    for mode in ('actual', 'canonical'):
        (out / (mode + '.asm')).write_bytes(asm)
    dll = out / 'class-bytes-match.dll'
    rsp = out / 'link.rsp'
    rsp.write_text(response(out, inputs), encoding='utf-8')
    inputs['link_response'] = S.artifact(rsp)
    return S.save(out / 'plan.json', dict(schema='class_bytes_match_component_plan_v1',
        verified=True, output=str(out), inputs=inputs, commands=commands(out, inputs), DLL=str(dll),
        process_counts=dict(ML=2, LINK=1), original_class_definition_admitted=False,
        Native_or_game_executed=False))


def physical(plan, e, pair):
    out = Path(plan['output'])
    raw = Path(plan['DLL']).read_bytes()
    image = e.PE(raw)
    S.require(set(image.exports) == {EXPORT} and len(image.frames) == 1
        and set(image.iats) == {'boom_heap_contains'}, 'Exact actual DLL export/import/frame envelope')
    # Close the import descriptor itself, not just the IAT symbol spelling.
    rva, size = image.directories[1]
    original, stamp, chain, name, first = struct.unpack_from('<5I', raw, image.offset(rva))
    text = raw[image.offset(name):].split(b'\0', 1)[0]
    S.require(text.lower() == b'boom-runtime.dll' and stamp == chain == 0
        and raw[image.offset(rva+20):image.offset(rva+20)+20] == bytes(20), 'Only the real runtime DLL descriptor')
    lookup = original or first
    thunk, terminator = struct.unpack_from('<2Q', raw, image.offset(lookup))
    S.require(thunk < (1 << 63) and terminator == 0
        and raw[image.offset(thunk)+2:].split(b'\0',1)[0] == b'boom_heap_contains'
        and image.iats['boom_heap_contains'] == first, 'Exact unique named runtime import')
    known, pending = {}, []
    materialized = e.materialize(image, str(out / 'actual.obj'), 'Class-bytes-recognizer', known, pending)
    S.require(materialized['verified'] and materialized['runtime_function_count'] == 1
        and materialized['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
        and not pending and set(map(tuple, materialized['runtime_functions'])) == set(image.frames),
        'Every actual object byte, relocation and unwind field belongs to the DLL')
    permissions = []
    for section, base in materialized['section_bases'].items():
        row = pair['normalized']['sections'][section]
        if row['size']:
            area = image.virtual_section(base, row['size'])
            S.require(all(bool(row['flags'] & bit) == bool(area['flags'] & bit)
                for bit in (0x20000000,0x40000000,0x80000000)), 'Exact object section R/W/X permissions')
            permissions.append(dict(section=section, RVA=base, bytes=row['size'], flags=area['flags']))
    pdata, pdata_size = image.directories[3]
    area = image.virtual_section(pdata, pdata_size)
    S.require(pdata_size == 12 and area['flags'] & 0x40000000 and not area['flags'] & 0xa0000000
        and not any(s['flags'] & 0x20000000 and s['flags'] & 0x80000000 for s in image.sections),
        'All three typed pdata fields are read-only; no writable executable section')
    return dict(verified=True, DLL=S.artifact(plan['DLL']), materialization=materialized,
        pending_named_targets=pending, named_import_DLLs=['boom-runtime.dll'],
        import_symbols=['boom_heap_contains'], exports=image.exports, frames=image.frames,
        section_permissions=permissions, complete_pdata_bytes=12)


def execute(plan_ref):
    plan = context(plan_ref)
    out = Path(plan['output'])
    inputs = plan['inputs']
    S.require(snapshot(inputs) == inputs, 'Frozen Source/runtime/tool inputs')
    source(inputs['source_verification'])
    c, e = C.readers(inputs)
    processes = []
    try:
        S.require(not any((out / name).exists() for name in ('actual.obj','canonical.obj','verification.json','class-bytes-match.dll')),
            'Do not rerun existing machine artifacts')
        for command in plan['commands'][:2]:
            row = C.run(command, out, C.TOOLS)
            processes.append(row)
            S.save(out / (command['stage']+'-process.json'), row)
            S.require(row['exit_code'] == 0, 'Natural assembly failure')
        actual, canonical = c.normalized_coff(out/'actual.obj'), c.normalized_coff(out/'canonical.obj')
        S.require(actual == canonical and actual['sections']['.pdata']['size'] == 12
            and actual['sections']['.pdata']['relocations'] == 3, 'Whole paired COFF and one complete FRAME')
        obj = e.COFF(str(out/'actual.obj'))
        try:
            imports = sorted({row[0] for row in obj.symbols.values() if row[2] == 0 and row[4] == 2})
            S.require(set(obj.public) == {EXPORT} and imports == ['boom_heap_contains'], 'Complete COFF exports and imports')
        finally:
            obj.close()
        pair = dict(verified=True, actual_object=S.artifact(out/'actual.obj'), canonical_object=S.artifact(out/'canonical.obj'),
            normalized=actual, whole_nondebug_COFF_equal=True, FRAME_count=1, exports=[EXPORT], imports=imports)
        pair_ref = S.save(out/'pair.json', pair)
        row = C.run(plan['commands'][2], out, C.TOOLS)
        processes.append(row)
        S.save(out/'LINK-process.json', row)
        S.require(row['exit_code'] == 0, 'Natural LINK failure')
        runtime_copy = out/'boom-runtime.dll'
        runtime_copy.write_bytes(S.checked(inputs['runtime_DLL']).read_bytes())
        S.require(S.artifact(runtime_copy)['digest'] == inputs['runtime_DLL']['digest'], 'Exact dependency copy')
        pe_ref = S.save(out/'physical.json', physical(plan, e, pair))
        S.require(snapshot(inputs) == inputs, 'Inputs unchanged after actual object/PE validation')
        return S.save(out/'verification.json', dict(schema='class_bytes_match_component_build_v1', verified=True,
            source_verification=inputs['source_verification'], plan=plan_ref, DLL=S.artifact(plan['DLL']),
            runtime_copy=S.artifact(runtime_copy), paired_COFF=pair_ref, physical_checkpoint=pe_ref,
            inputs=inputs, inputs_before_after_equal=True, processes=processes, process_counts=dict(ML=2,LINK=1),
            Native_executed=False, original_class_definition_admitted=False, original_game_started=False))
    except BaseException as error:
        if not (out/'first-failure.json').exists():
            S.save(out/'first-failure.json', dict(verified=False, error=repr(error), traceback=traceback.format_exc(),
                plan=plan_ref, completed_processes=processes, inputs_before=inputs, inputs_after=snapshot(inputs)))
        raise


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument('--output', type=Path)
    group.add_argument('--plan', type=Path)
    for name in ('source-verification', 'runtime-dir', 'pe-reader', 'pe-base-reader'):
        ap.add_argument('--'+name, type=Path)
    ap.add_argument('--plan-sha256')
    ap.add_argument('--execute-root', action='store_true')
    args = ap.parse_args()
    if args.output:
        S.require(not args.execute_root, 'Execute the frozen plan with its digest in a separate invocation')
        S.require(all(getattr(args, key) for key in ('source_verification','runtime_dir','pe_reader','pe_base_reader')),
            'Preparation requires explicit Source/runtime/PE authorities')
        result = prepare(args)
    else:
        result = S.artifact(args.plan)
        S.require(result['digest']['sha256'] == args.plan_sha256, 'Explicit complete plan digest')
        if args.execute_root:
            result = execute(result)
    print(json.dumps(result))
