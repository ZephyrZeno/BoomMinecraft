"""Prepare a Source-owned client matrix reader; never assembles or loads code."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / 'native/providers/vulkan_java_matrix_read_v1.asm.inc'
ABI = ROOT / 'native-config/vulkan_java_matrix_abi.json'
FACTS_SHA = 'a661e4d19dfd3ca4659fa8765fa13c98459433f1dcf88292db3c8b07e88b0dd9'
NAMESPACE = 'b3f1a34097ddbff273a5e504066309fb8e2afe17a65d74a159a47350f4913fef'
LANES = tuple('m' + str(c) + str(r) for c in range(4) for r in range(4))
PREFIX = 'boom_vulkan_java_matrix_'
EXPORTS = (PREFIX + 'read_v1', PREFIX + 'pool_v1', PREFIX + 'heap_cell_v1',
    PREFIX + 'layout_57383_v1', PREFIX + 'layout_57384_v1', PREFIX + 'layout_36567_v1')
IMPORTS = ('boom_field_address', 'boom_heap_contains', 'boom_runtime_type')


def need(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def checked(ref):
    now = artifact(ref['path'])
    need(now['digest'] == {k: ref['digest'][k] for k in ('size', 'sha256')}, 'Changed matrix Source input: ' + ref['path'])
    return Path(now['path'])


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[name] = result
    spec.loader.exec_module(result)
    return result


def save(path, value):
    path = Path(path).resolve()
    need(path.is_relative_to(ROOT / '.boom'), 'Only ignored matrix Source outputs')
    with path.open('x', encoding='utf8', newline='\n') as stream:
        stream.write(value if isinstance(value, str) else json.dumps(value, indent=2) + '\n')
    return artifact(path)


def source_inputs(facts_file, retained_file):
    facts_ref, retained_ref = artifact(facts_file), artifact(retained_file)
    need(facts_ref['digest']['sha256'] == FACTS_SHA, 'Locked independent22-input client facts')
    facts = json.loads(checked(facts_ref).read_bytes())
    retained = json.loads(checked(retained_ref).read_bytes())
    need(retained['verified'] and retained['facts'] == facts_ref and retained['original_facts_unchanged'], 'Exact retained-byte source map')
    mappings = {str(Path(row['original']['path']).resolve()).casefold(): row for row in retained['mappings']}
    inputs = [facts_ref, retained_ref]
    resolved = {}
    for old in facts['inputs']:
        key = str(Path(old['path']).resolve()).casefold()
        row = mappings.get(key)
        if row:
            need(row['original']['digest'] == old['digest'] and row['retained']['digest'] == old['digest'], 'Retained replacement is byte-identical')
            actual = artifact(checked(row['retained']))
        else:
            actual = artifact(checked(old))
        resolved[key] = actual
        inputs.append(actual)
    need(len(facts['inputs']) == 22 and facts['inputs_before_after_equal'] and facts['Source_only'] and
        not facts['actual_client_COFF_or_PE_admitted'] and facts['namespace']['input_fingerprint'] == NAMESPACE and
        facts['namespace']['type_capacity'] == 123645, 'Original client Source scope only')
    return facts, inputs, resolved


def project(facts, resolved):
    """Finite source projection. No original-graph generation or machine reads."""
    need(facts['namespace']['input_fingerprint'] == NAMESPACE and facts['matrix']['output_lane_order'] == list(LANES), 'Client namespace and logical lane order')
    I = module('vulkan_java_matrix_original_Class', ROOT / 'scripts/verify-translation-ir.py')
    joml = facts['original_Classes']['org/joml/Matrix4f']['archive']
    with zipfile.ZipFile(checked(joml)) as archive:
        base_blob = archive.read('org/joml/Matrix4f.class')
        stack_blob = archive.read('org/joml/Matrix4fStack.class')
    base, stack = I.Source(base_blob), I.Source(stack_blob)
    need(hashlib.sha256(base_blob).hexdigest() == facts['original_Classes'][base.name]['Class']['sha256'] and
        stack.parent == base.name, 'Original base and genuine subclass bytes')
    meta_ref, = [ref for key, ref in resolved.items() if key.endswith('runtime-metadata\\index.zip') or key.endswith('runtime-metadata/index.zip')]
    direct = {57383, 57384, 36567}
    wanted = set(direct)
    for ty in facts['TYPE_rows']:
        if ty['id'] in direct:
            wanted.update(ty['ancestors'])
            if ty['kind'] in (1, 3) and ty['parent_component'] is not None:
                wanted.add(ty['parent_component'])
    types = {}
    with zipfile.ZipFile(checked(meta_ref)) as archive:
        # Resolve the small logical descriptor closure, never model the full graph.
        while wanted - types.keys():
            missing = wanted - types.keys()
            tokens = tuple(('"id":' + str(cid) + ',').encode() for cid in missing)
            with archive.open('types.jsonl') as stream:
                for line in stream:
                    if any(token in line[:35] for token in tokens):
                        row = json.loads(line); types[row['id']] = row
            need(missing <= types.keys(), 'Every actual logical TYPE dependency exists')
            for cid in missing:
                row = types[cid]; wanted.update(row['ancestors'])
                if row['kind'] in (1, 3) and row['parent_component'] is not None:
                    wanted.add(row['parent_component'])
        rtokens = tuple(('"type_id":' + str(cid) + ',').encode() for cid in direct)
        with archive.open('runtime.jsonl') as stream:
            runtime = [json.loads(line) for line in stream if any(token in line for token in rtokens)]
    need(len(runtime) == 3 and types[57384]['name'] == stack.name and
        types[57384]['source_sha256'] == hashlib.sha256(stack_blob).hexdigest(), 'Source subclass TYPE/RTYP')
    declarations = []
    for parsed, cid in ((base, 57383), (stack, 57384)):
        for index, field in enumerate(parsed.fields):
            if not field['access'] & 8:
                declarations.append(dict(owner=cid, index=index, name=field['name'], descriptor=field['descriptor'], access=field['access']))
    layouts = {}
    for cid in (57383, 57384):
        ds = [field for field in declarations if field['owner'] == 57383 or cid == 57384]
        refs = [field for field in ds if field['descriptor'][0] in '[L']
        scalars = [field for field in ds if field['descriptor'][0] not in '[L']
        offset = 0; fields = []
        for field in refs + scalars:
            width = 8 if field in refs else {'I': 4, 'F': 4, 'J': 8, 'D': 8, 'Z': 1, 'B': 1, 'S': 2, 'C': 2}[field['descriptor']]
            offset = (offset + width - 1) & -width
            fields.append(dict(member=field, offset=offset, reference=field in refs, storage_bytes=width))
            offset += width
        layouts[cid] = dict(payload_bytes=offset, reference_prefix=len(refs), fields=fields)
    layouts[36567] = {key: facts['source_layouts']['gfn'][key] for key in ('payload_bytes', 'reference_prefix')}
    layouts[36567]['fields'] = facts['source_layouts']['gfn']['physical_fields']
    for row in runtime:
        cid = row['type_id']; layout = layouts[cid]
        need(row['kind'] == 0 and row['tag_symbol'] == 'boom_layout' + str(cid) and row['payload_bytes'] == layout['payload_bytes'] and
            row['reference_prefix'] == layout['reference_prefix'], 'Independent full original class layout equals RTYP')
    maps = []
    for name in LANES:
        original, = [row for row in facts['FMAP_fields'] if row['owner'] == base.name and row['member']['name'] == name]
        need(original['storage_bytes'] == 4 and not original['reference'] and {row['receiver_class'] for row in original['original_receiver_rows']} == {57383, 57384}, 'Original4-byte two-receiver matrix FMAP')
        for receiver in original['original_receiver_rows']:
            actual, = [field for field in layouts[receiver['receiver_class']]['fields'] if field['member']['owner'] == 57383 and field['member']['name'] == name]
            need(actual['offset'] == receiver['offset'], 'Actual subclass reference-prefix shift preserved')
        maps.append(dict(name=name, id=original['FMAP_id'], rows=original['original_receiver_rows'], storage_bytes=4, reference=False))
        method, = [method for method in base.methods if method['name'] == name and method['descriptor'] == '()F']
        ops = list(I.stream(base.code(method)['bytes']))
        need([op['opcode'] for op in ops] == [42, 180, 174] and base.member(ops[1]['operand']['Constant']) == dict(owner=base.name, name=name, descriptor='F'), 'Original logical getter to field identity')
    contract = dict(schema='vulkan_java_matrix_source_slice_v1', namespace=facts['namespace'], lane_order=list(LANES),
        admitted_reader_types=[57383, 57384], wrong_type_fixture_only=36567, TYPEs=[types[cid] for cid in sorted(types)],
        runtime_rows=sorted(runtime, key=lambda row: row['type_id']), layouts=layouts, field_maps=maps,
        original_base_Class=dict(size=len(base_blob), sha256=hashlib.sha256(base_blob).hexdigest()),
        original_subclass_Class=dict(size=len(stack_blob), sha256=hashlib.sha256(stack_blob).hexdigest()),
        exact_original_declared_scalar_getters_verified=True, actual_original_Java_execution=False,
        original_client_graph_admitted=False, GUI_or_Vulkan_admitted=False)
    return contract, [artifact(I.__file__), artifact(checked(joml)), meta_ref]


def label(kind, cid):
    return PREFIX + kind + '_' + str(cid) + '_v1'


def metadata(contract):
    lines = ['.const', 'ALIGN 8', 'vjm_readonly_begin LABEL BYTE']
    for row in contract['TYPEs']:
        cid = row['id']; parent = 'OFFSET ' + label('type', row['parent_component']) if row['parent_component'] is not None else '0'
        ancestors = 'OFFSET ' + label('ancestors', cid) if row['ancestors'] else '0'
        lines += ['ALIGN 8', label('type', cid) + f" DWORD 054595045h,1,{row['kind']},{row['marker_flags']}",
            f' QWORD {parent},{ancestors}', f" DWORD {len(row['ancestors'])},0"]
        if row['ancestors']:
            lines += [label('ancestors', cid) + ' LABEL QWORD'] + [' QWORD OFFSET ' + label('type', value) for value in row['ancestors']]
    for key, layout in contract['layouts'].items():
        cid = int(key); symbol = label('layout', cid)
        lines += ['ALIGN 8', 'PUBLIC ' + symbol, symbol + f" DWORD 04F424A43h,2", f" QWORD {layout['payload_bytes']}", f" DWORD {layout['reference_prefix']},{len(layout['fields'])}"]
    lines += ['ALIGN 8', 'vjm_runtime_rows LABEL BYTE']
    for row in contract['runtime_rows']:
        cid = row['type_id']
        lines += [' QWORD OFFSET ' + label('layout', cid) + ',OFFSET ' + label('type', cid),
            f" DWORD {cid},0", f" QWORD {row['payload_bytes']}", f" DWORD {row['reference_prefix']},0"]
    for row in contract['field_maps']:
        fid = row['id']; lines += ['ALIGN 8', label('record', fid) + ' DWORD 0464D4150h,1,2,4,0,0',
            ' QWORD OFFSET ' + label('field_rows', fid), label('field_rows', fid) + ' LABEL DWORD']
        lines += [f" DWORD {item['receiver_class']},{item['offset']}" for item in row['rows']]
    lines += ['ALIGN 8', 'vjm_fmap_table LABEL QWORD'] + [' QWORD OFFSET ' + label('fmap', row['id']) for row in contract['field_maps']]
    lines += ['ALIGN 8', 'vjm_source_identity LABEL BYTE']
    for value in (NAMESPACE, contract['original_base_Class']['sha256'], FACTS_SHA):
        lines += [' BYTE ' + ','.join(str(byte) for byte in bytes.fromhex(value))]
    lines += ['ALIGN 8', 'PUBLIC ' + PREFIX + 'pool_v1', PREFIX + 'pool_v1 DWORD 0314D4A56h,1,128,16',
        ' QWORD OFFSET ' + PREFIX + 'heap_cell_v1,OFFSET vjm_runtime_map',
        ' QWORD OFFSET ' + label('type', 57383) + ',OFFSET ' + label('type', 57384),
        ' QWORD OFFSET vjm_fmap_table,OFFSET vjm_source_identity',
        ' QWORD OFFSET ' + label('layout', 57383) + ',OFFSET ' + label('layout', 57384),
        ' QWORD OFFSET vjm_readonly_begin,OFFSET vjm_readonly_end',
        ' QWORD OFFSET vjm_writable_begin,OFFSET vjm_writable_end', ' QWORD 123645,0', 'vjm_readonly_end LABEL BYTE',
        '.data', 'ALIGN 8', 'vjm_writable_begin LABEL BYTE', 'PUBLIC ' + PREFIX + 'heap_cell_v1', PREFIX + 'heap_cell_v1 QWORD 0',
        'vjm_runtime_map DWORD 052545950h,2,3,123645', ' QWORD OFFSET vjm_runtime_rows,0,OFFSET vjm_runtime_slots', ' DWORD 15,0',
        'vjm_runtime_slots QWORD 16 DUP(0)', 'vjm_writable_end LABEL BYTE', '.code']
    for row in contract['field_maps']:
        fid = row['id']; fn = label('fmap', fid)
        lines += [fn + ' PROC PRIVATE', ' lea r8,' + label('record', fid), ' lea r9,vjm_runtime_map', ' jmp boom_field_address', fn + ' ENDP']
    return '\n'.join(lines) + '\n'


def audit(assembly):
    need('; @SOURCE_METADATA@' not in assembly and set(re.findall(r'^PUBLIC (\w+)$', assembly, re.M)) == set(EXPORTS), 'Exact six matrix reader/fixture data exports')
    need(tuple(re.findall(r'^EXTERN (\w+):PROC$', assembly, re.M)) == ('boom_heap_contains', 'boom_runtime_type', 'boom_field_address'), 'Only existing ASM validation services imported')
    need(re.findall(r'^(\w+) PROC FRAME$', assembly, re.M) == [EXPORTS[0]], 'Exactly one public FRAME')
    need(not re.search(r'^\s*(?:movss|movaps|movups|addss|mulss|subss|divss|fld|fst|call\s+(?:Virtual|vk|gl))\b', assembly, re.M | re.I), 'Raw scalar bits only; noFP/OS/GPU implementation')
    need(assembly.count(' call QWORD PTR [r15+r14*8]') == 1 and 'cmp r14d,16\n jb vjm_lane' in assembly, 'Exactly16 logical FMAP reads')
    for call in ('call boom_heap_contains', 'call boom_runtime_type'):
        need(call + '\n cmp DWORD PTR [rbx],0\n jne vjm_done\n cmp QWORD PTR [rbx+16],0\n jne vjm_done' in assembly, 'Complete Context guard after ' + call)
    need('cmp QWORD PTR [rbx+16],0\n jne vjm_done\n ; Output' in assembly, 'Full pending entry guard')
    need('vjm_copy:\n mov rax,QWORD PTR [rdx]\n mov QWORD PTR [rsi],rax' in assembly and assembly.index('cmp r14d,16') < assembly.index('vjm_copy:'), 'Only completed private capture reaches native publication')
    need(len(re.findall(r'^boom_vulkan_java_matrix_fmap_\d+_v1 PROC PRIVATE$', assembly, re.M)) == 16 and
        assembly.count(' jmp boom_field_address') == 16 and assembly.count(' DWORD 57384,8\n') == 1, 'Sixteen original FMAP32 records with subclass offset')
    return dict(verified=True, FRAME_count=1, FMAP_tail_procedures=16, imports=list(IMPORTS), exports=list(EXPORTS),
        private_capture_bytes=64, FP_arithmetic=False, transpose=False, helper_full_Context_guards=True)


def prepare(args):
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored Source output')
    facts, inputs, resolved = source_inputs(args.facts, args.retained_inputs)
    contract, direct = project(facts, resolved)
    template = TEMPLATE.read_text(encoding='utf8'); inputs += direct + [artifact(__file__), artifact(TEMPLATE), artifact(ABI)]
    need(template.count('; @SOURCE_METADATA@') == 1, 'One explicit immutable metadata seam')
    assembly = template.replace('; @SOURCE_METADATA@', metadata(contract))
    checks = audit(assembly)
    need(json.loads(ABI.read_bytes())['source_domain']['type_capacity'] == contract['namespace']['type_capacity'], 'Exact matrix ABI/source cohort')
    for ref in inputs:
        checked(ref)
    output.mkdir(parents=True)
    c = save(output / 'contract.json', contract)
    actual = save(output / 'actual.asm', assembly); canonical = save(output / 'canonical.asm', assembly)
    return save(output / 'verification.json', dict(schema='vulkan_java_matrix_Source_verification_v1', verified=True, Source_only=True,
        contract=c, assembly=actual, canonical_assembly=canonical, ABI=artifact(ABI), Source_checks=checks,
        facts=artifact(args.facts), retained_inputs=artifact(args.retained_inputs), inputs=inputs, inputs_before_after_equal=True,
        ML_LINK_Native_JVM_GPU_executed=False, real_Java_getter_or_render_thread_admitted=False, full_game_ready=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--facts', type=Path, default=ROOT / '.boom/vulkan-client-value-source-v713-a/client-values-facts-a.json')
    parser.add_argument('--retained-inputs', type=Path, default=ROOT / '.boom/vulkan-client-value-source-v713-a/retained-inputs-a.json')
    parser.add_argument('--output', type=Path, required=True)
    print(json.dumps(prepare(parser.parse_args())), flush=True)
