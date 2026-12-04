"""Select original no-clinit initialization work over a real archive graph.

Original static constants, superclass/default-interface order and original
trampolines are replayed separately from Java method execution qualification.
Outputs propose missing descriptors/storage and guarded initialization Source;
they never seed initialized/loaded state, allocate Java IDs or execute a VM.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import mmap
from pathlib import Path
import re
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'original_no_clinit_initialization_selection_v1'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value


A = load('initializer_Source_IO', ROOT / 'scripts/class-shared-archive-source.py')
L = load('initializer_original_Lambda_inputs', ROOT / 'scripts/normal-lambda-source.py')
V = load('initializer_original_state_verifier', ROOT / 'scripts/verify-batch-class-state.py')
need = A.need


def normalized_ref(ref):
    digest = ref.get('digest', ref)
    return dict(path=str(Path(ref['path']).resolve()), digest={key: digest[key] for key in ('size', 'sha256')})


def original_state(sources, catalogue, state):
    raw = sources.raw(catalogue)
    need((raw.name, raw.access, state['source_sha256']) ==
         (catalogue['name'], catalogue['access'], catalogue['origin']['sha256']), 'Exact original Class/state identity')
    need((state['class_id'], state['name'], state['access']) == (catalogue['id'], raw.name, raw.access), 'Entire original class-state declaration identity')
    initializers = [m for m in raw.methods if m['name'] == '<clinit>']
    need(len(initializers) <= 1 and bool(initializers) == bool(state['initializer']), 'Complete original clinit inventory')
    if initializers:
        m = initializers[0]; slot = raw.methods.index(m); code = raw.code(m)
        need(m['descriptor'] == '()V' and code is not None and
             state['initializer']['method'] == catalogue['method_ids'][slot] and
             state['initializer']['code_sha256'] == hashlib.sha256(code['bytes']).hexdigest(), 'Original clinit Code/UID')
    fields = []
    for i, field in enumerate(raw.fields):
        if not field['access'] & 8: continue
        cp = field['constant_value']; descriptor = field['descriptor']; reference = descriptor.startswith(('L', '['))
        bits, string = V.constant_bits(descriptor, raw.symbol(cp), cp) if cp is not None else (0, None)
        width = 8 if reference else dict(Z=1,B=1,C=2,S=2,I=4,F=4,J=8,D=8)[descriptor]
        fields.append(dict(index=i, name=field['name'], descriptor=descriptor, access=field['access'], reference=reference,
            declared_storage_bytes=width, constant=cp, initial_bits=bits, string_constant=string))
    need(fields == state['fields'] and state['diagnostic'] is None, 'Every original static field/ConstantValue is preserved')
    dependencies = []
    if not raw.access & 0x200:
        if raw.parent:
            parent = sources.lookup(catalogue['origin']['loader'], raw.parent)
            need(parent is not None, 'Resolved original superclass'); dependencies.append(parent['id'])
        seen = set()
        def visit(target):
            need(target is not None, 'Resolved original direct superinterface')
            cid = target['id']
            if cid in seen: return
            seen.add(cid); parsed = sources.raw(target)
            for name in parsed.interfaces: visit(sources.lookup(target['origin']['loader'], name))
            # JVMS 5.5 recursive enumeration, including synthetic/private
            # concrete instance declarations; interfaces initialize themselves
            # without automatically initializing their superinterfaces.
            if any(m['name'] not in ('<init>', '<clinit>') and not m['access'] & (8 | 0x400) for m in parsed.methods):
                dependencies.append(cid)
        for name in raw.interfaces: visit(sources.lookup(catalogue['origin']['loader'], name))
    need(dependencies == state['dependencies'], 'Original superclass/default-interface postorder and deduplication')
    return raw, fields


def actual_owners(objects, wanted, inputs):
    owners = {name: [] for name in wanted}
    for index, ref in enumerate(objects):
        path = inputs.pin('actual_COFF/' + str(index), ref)
        with path.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
            need(len(data) >= 20, 'Complete current COFF header')
            machine, nsec, _, at, count, opt, _ = struct.unpack_from('<HHLLLHH', data)
            strings = at + count * 18
            need(machine == 0x8664 and opt == 0 and at >= 20 + nsec * 40 and strings + 4 <= len(data), 'Current AMD64 symbol bounds')
            length = struct.unpack_from('<I', data, strings)[0]
            need(strings + length == len(data), 'Complete current COFF string table')
            i = 0
            while i < count:
                offset = at + i * 18
                value, section, kind, storage, aux = struct.unpack_from('<LhHBB', data, offset + 8)
                need(i + aux < count, 'Complete COFF auxiliary records')
                if storage == 2 and section > 0:
                    name = data[offset:offset + 8]
                    if name[:4] == bytes(4):
                        pos = struct.unpack_from('<I', name, 4)[0]; need(4 <= pos < length, 'Bounded long symbol')
                        end = data.find(b'\0', strings + pos, strings + length); need(end >= 0, 'Terminated symbol')
                        name = data[strings + pos:end]
                    else: name = name.rstrip(b'\0')
                    name = name.decode('ascii')
                    if name in owners: owners[name].append(dict(object=ref, section=section, offset=value, kind=kind))
                i += 1 + aux
    need(all(len(rows) <= 1 for rows in owners.values()), 'Unique actual owner for each finite initialization symbol')
    return owners


def procedure(text, name):
    match = re.search(r'(?m)^' + re.escape(name) + r' PROC(?: PRIVATE)?(?: FRAME)?\n.*?^' + re.escape(name) + r' ENDP', text, re.S)
    need(match is not None, 'Actual original Source PROC: ' + name)
    return match[0] + '\n'


def guarded(original, cid):
    name = 'boom_batch_initialize_' + str(cid); text = original; edits = []
    def change(before, after):
        nonlocal text
        need(text.count(before) == 1, 'Unique original initialization seam')
        at = text.index(before); edits.append(dict(offset=at, before=before, after=after))
        text = text[:at] + after + text[at + len(before):]
    before = ' mov QWORD PTR [rsp+56],rdx\n'
    change(before, before + f' test rcx,rcx\n jz {name}_null\n cmp DWORD PTR [rcx],0\n jne {name}_done\n cmp QWORD PTR [rcx+16],0\n jne {name}_done\n')
    calls = list(re.finditer(r'(?m)^ call [^\n]+\n', text))
    for call in reversed(calls):
        at = call.end(); after = f' mov r10,QWORD PTR [rsp+48]\n cmp DWORD PTR [r10],0\n jne {name}_done\n cmp QWORD PTR [r10+16],0\n jne {name}_done\n'
        edits.append(dict(offset=at, before='', after=after)); text = text[:at] + after + text[at:]
    before = f' mov eax,DWORD PTR [r10]\n add rsp,72\n ret\n{name} ENDP'
    change(before, f' mov eax,DWORD PTR [r10]\n test eax,eax\n jnz {name}_return\n cmp QWORD PTR [r10+16],0\n setne al\n jmp {name}_return\n{name}_null:\n mov eax,1\n{name}_return:\n add rsp,72\n ret\n{name} ENDP')
    restored = text
    for edit in reversed(edits):
        at = edit['offset']; need(restored[at:at + len(edit['after'])] == edit['after'], 'Initializer inverse offset')
        restored = restored[:at] + edit['before'] + restored[at + len(edit['after']):]
    need(restored == original, 'Complete original trampoline Source inverse')
    return text, dict(edits=edits, complete_original_Source_inverse=True, full_QWORD_pending=True, original_FRAME_bytes=72)


def project(current_state, selection):
    X = A.Inputs(); state = X.read('current_state', current_state)
    graph = X.read('current_graph', ROOT / state['graph'])
    namespace_ref = A.artifact(ROOT / state['namespace']); namespace = X.read('namespace', namespace_ref)
    definition = X.read('archive_definition_model', ROOT / state['definition_model'])
    closure = X.read('original_selection', Path(selection) / 'closure.json')
    sourcev = X.read('original_SourceV', Path(selection) / 'selection-verification.json')
    need(graph['verified'] and len(graph['objects']) == state['objects'] and graph['namespace'] == namespace_ref,
         'Actual current graph and exact namespace')
    need(sourcev['verified'] and sourcev['closure_manifest_sha256'] == X.refs['original_selection']['digest']['sha256'], 'Original Source selection proof')
    sources = L.Sources(Path(closure['batch']), Path(closure['plan']))
    need(sources.base['input_fingerprint'] == closure['source_input_fingerprint'], 'Original untransformed source realm')
    need(sources.base['batch_summary']['digest']['sha256'] == closure['source_batch_summary_sha256'] and
         sources.base['source_classes']['digest']['sha256'] == closure['source_classes_sha256'], 'Exact executable SourceV batch and original Class catalogue')
    need(definition['Source_epoch'] == state['Source_epoch'] and definition['type_capacity'] == namespace['type_capacity'], 'Current archive namespace/epoch')
    for row in definition['rows']:
        need(row['original_Class_SHA256'] == sources.classes[row['class_id']]['origin']['sha256'], 'Each archive seed joins the original Class bytes')
    with zipfile.ZipFile(X.pin('original_class_state_index', sources.summary['class_state']['index'])) as archive:
        states = {row['class_id']: row for line in archive.open('classes.jsonl') if (row := json.loads(line))}
    selected = {row['class_id']: row for row in closure['selected_classes']}
    seeds = {row['class_id'] for row in definition['rows']}; scope = set()
    def include(cid):
        if cid in scope: return
        need(cid in states, 'Original archive Class has class-state source')
        scope.add(cid)
        for dependency in states[cid]['dependencies']: include(dependency)
    for cid in seeds: include(cid)
    wanted = set(); raw = {}; errors = {}; field_inventory = {}
    for cid in sorted(scope):
        try:
            raw[cid], field_inventory[cid] = original_state(sources, sources.classes[cid], states[cid])
            need(not sources.classes[cid]['origin'].get('generated'), 'Original Class only')
            if cid not in selected: need(states[cid]['initializer'] is None, 'Unselected Java clinit body is outside no-clinit profile')
        except (ValueError, KeyError) as error: errors[cid] = str(error)
        wanted.update(('boom_class' + str(cid), 'boom_batch_initialize_' + str(cid), 'boom_batch_class_failure_root' + str(cid)))
        if states[cid]['initializer']: wanted.add('boom_m' + str(states[cid]['initializer']['method']) + '_body')
        for field in states[cid]['fields']:
            wanted.add('boom_s' + str(cid) + '_' + str(field['index']))
            if field['string_constant'] is not None: wanted.add('boom_batch_literal_load_' + str(cid) + '_' + str(field['string_constant']))
    owners = actual_owners(graph['objects'], wanted, X)
    source_units = {}; source_text = {}
    for unit in sourcev['verified_assembly_objects']['units']:
        source_units[str(Path(unit['object']['path']).resolve()).casefold()] = unit
    literal_units = sources.summary['string_literals']['units']
    for unit in literal_units:
        source_units[str(Path(unit['object']['path']).resolve()).casefold()] = unit
    # The selected SourceV can regroup the same functions into newer objects.
    # Admit the actual retained partition only through its original receipt;
    # selected initializer function hashes remain mandatory below.
    receipts = {Path(ref['path']).parent / 'receipt.json' for ref in graph['objects']}
    for path in sorted(receipts):
        if not path.is_file(): continue
        receipt = X.read('actual_partition/' + str(path), path)
        if receipt.get('scope') != 'source_preserving_parallel_initialization_closure': continue
        for unit in receipt['units']:
            if normalized_ref(unit['object']) in graph['objects']:
                source_units[str(Path(unit['object']['path']).resolve()).casefold()] = unit
    records = {}; reused = {}
    for cid in sorted(scope - errors.keys()):
        original = states[cid]; name = 'boom_batch_initialize_' + str(cid)
        work = bool(original['dependencies'] or original['initializer'] or any(f['constant'] is not None for f in original['fields']))
        try:
            constants = []
            for field in original['fields']:
                if field['string_constant'] is None: continue
                symbol = 'boom_batch_literal_load_' + str(cid) + '_' + str(field['string_constant'])
                [owner] = owners[symbol]; key = owner['object']['path'].casefold()
                need(key in source_units, 'Original literal helper must be actual Source-bound machine code')
                unit = source_units[key]; need(normalized_ref(unit['object']) == owner['object'], 'Literal owner complete object identity')
                if 'sha1' in unit['object'].get('digest', {}):
                    with Path(owner['object']['path']).open('rb') as stream:
                        need(hashlib.file_digest(stream, 'sha1').hexdigest() == unit['object']['digest']['sha1'], 'Original literal object SHA1 also matches')
                if key not in source_text: source_text[key] = X.pin('literal_Source/' + key, unit['assembly']).read_text()
                proc = procedure(source_text[key], symbol)
                need('boom_java_string_literal' in proc, 'Original actual literal service delegation')
                constants.append(dict(field=field, original_constant=sources.raw(sources.classes[cid]).symbol(field['constant']),
                    literal_symbol=symbol, actual_owner=owner, original_Source=unit['assembly'], procedure_SHA256=hashlib.sha256(proc.encode()).hexdigest()))
            if cid in selected:
                need(selected[cid] == original and owners['boom_class' + str(cid)], 'Existing selected Class descriptor and entire state')
                if work:
                    [owner] = owners[name]; key = owner['object']['path'].casefold()
                    need(key in source_units and normalized_ref(source_units[key]['object']) == owner['object'], 'Existing initializer actual owner matches selected Source')
                    unit = source_units[key]
                    if key not in source_text: source_text[key] = X.pin('selected_Source/' + key, unit['assembly']).read_text()
                    proc = procedure(source_text[key], name)
                    need(hashlib.sha256(proc.encode()).hexdigest() == closure['selected_function_sha256'][name], 'Whole selected initializer Source hash')
                if original['initializer']:
                    init = original['initializer']; method = closure['selected_methods'].get(str(init['method']))
                    need(method is not None and method['class_id'] == cid and method['code_sha256'] == init['code_sha256'], 'Existing Java clinit has executable Source selection')
                    symbol = 'boom_m' + str(init['method']) + '_body'
                    [owner] = owners[symbol]; key = owner['object']['path'].casefold()
                    need(key in source_units and normalized_ref(source_units[key]['object']) == owner['object'], 'Existing Java clinit body has actual current Code owner')
                reused[cid] = dict(class_id=cid, source_state=original, constants=constants, descriptor_owner=owners['boom_class' + str(cid)], initializer_owner=owners[name])
                continue
            need(not owners['boom_class' + str(cid)], 'New descriptor must not duplicate an actual Class descriptor')
            need(not owners['boom_batch_class_failure_root' + str(cid)], 'New failure root must not duplicate current storage')
            unit = sources.summary['class_state']['units'][original['assembly_unit']]
            key = unit['assembly']['path'].casefold()
            if key not in source_text: source_text[key] = X.pin('original_initializer_unit/' + str(original['assembly_unit']), unit['assembly']).read_text()
            proc = procedure(source_text[key], name) if work else None
            if work: need('\n'.join(line.strip() for line in proc.splitlines()) == V.initialization_body(original), 'Whole original generated initializer source')
            records[cid] = dict(class_id=cid, name=original['name'], original_origin=sources.classes[cid]['origin'],
                source_state=original, original_Source=unit['assembly'], original_procedure=proc, constants=constants,
                previous_initializer_owner=owners[name], initialization_dependencies=original['dependencies'],
                has_initialization_work=work, descriptor_symbol='boom_class' + str(cid),
                failure_root_symbol='boom_batch_class_failure_root' + str(cid),
                reused_static_fields=[f for f in original['fields'] if owners['boom_s' + str(cid) + '_' + str(f['index'])]],
                new_static_fields=[f for f in original['fields'] if not owners['boom_s' + str(cid) + '_' + str(f['index'])]])
        except (ValueError, KeyError) as error: errors[cid] = str(error)
    while True:
        invalid = {cid: dependency for cid, row in records.items() for dependency in row['initialization_dependencies']
                   if dependency not in records and dependency not in reused}
        if not invalid: break
        for cid, dependency in invalid.items(): errors[cid] = 'Unprovided initialization dependency: ' + str(dependency); records.pop(cid)
    # Existing selected initialization is not recompiled by this profile. Its
    # whole prior closure remains a separate, actual linked capability.
    inputs = [A.artifact(__file__), A.artifact(V.__file__), A.artifact(L.__file__), A.artifact(L.I.__file__),
              *[ref for ref in sources.base.values() if isinstance(ref, dict) and 'path' in ref and 'digest' in ref], *X.refs.values()]
    return dict(records=[records[cid] for cid in sorted(records)], reused=[reused[cid] for cid in sorted(reused)],
        exclusions=[dict(class_id=cid, reason=errors[cid]) for cid in sorted(errors)], archive_seed_count=len(seeds),
        inputs=inputs, namespace=namespace_ref, current_state=X.refs['current_state'], graph=X.refs['current_graph'])


def render(result):
    roots = []; primitives = []; descriptors = []; procedures = []; inverses = []
    for row in result['records']:
        cid = row['class_id']; roots.append(row['failure_root_symbol'])
        for field in row['new_static_fields']:
            (roots if field['reference'] else primitives).append('boom_s' + str(cid) + '_' + str(field['index']))
        initializer = 'OFFSET boom_batch_initialize_' + str(cid) if row['has_initialization_work'] else '0'
        descriptors.append(f'PUBLIC boom_class{cid}\nboom_class{cid} DWORD 0434C4153h,2,0,0\n QWORD {initializer}\n DWORD {cid},0\n QWORD 0,0,0,OFFSET {row["failure_root_symbol"]}\n')
        if row['has_initialization_work']:
            proc, inverse = guarded(row['original_procedure'], cid)
            procedures.append('PUBLIC boom_batch_initialize_' + str(cid) + '\n' + proc + '\n'); inverses.append(dict(class_id=cid, **inverse))
    text = '.data?\nALIGN 8\nPUBLIC boom_initializer_source_roots\nboom_initializer_source_roots LABEL QWORD\n'
    text += ''.join('PUBLIC ' + name + '\n' + name + ' QWORD ?\n' for name in roots + primitives)
    text += '.data\nALIGN 8\n' + ''.join(descriptors) + '.code\n' + ''.join(procedures)
    defined = set(re.findall(r'(?m)^(boom_\w+)\s+(?:PROC|LABEL|DWORD|QWORD)\b', text))
    defined.update(re.findall(r'(?m)^\s*(boom_\w+):', text))
    referenced = set(re.findall(r'\bboom_\w+\b', text)) - defined
    calls = set(re.findall(r'(?m)^\s*call (boom_\w+)', text))
    text = 'option casemap:none\n' + ''.join('EXTERN ' + name + ':' + ('PROC' if name in calls else 'BYTE') + '\n' for name in sorted(referenced)) + text + '\nEND\n'
    return text, inverses, roots, primitives


def validate(path):
    """Reopen the original Class, selected Source and current actual COFFs."""
    proof = json.loads(Path(path).read_bytes())
    need(proof['schema'] == SCHEMA and proof['verified'] and proof['Source_only'], 'Exact initializer Source schema')
    for ref in proof['inputs']:
        need(A.artifact(ref['path']) == ref, 'Frozen initializer Source input')
    actual = project(Path(proof['current_state']['path']), Path(proof['original_selection']))
    need(A.artifact(proof['selection']['path']) == proof['selection'] and
         actual == json.loads(Path(proof['selection']['path']).read_bytes()), 'Whole selection genuinely reprojected from original and actual sources')
    text, inverses, roots, primitives = render(actual)
    need(A.artifact(proof['assembly']['path']) == proof['assembly'] and
         Path(proof['assembly']['path']).read_text() == text, 'Whole descriptor/storage/guarded-Source replay')
    need(A.artifact(proof['Source_inverses']['path']) == proof['Source_inverses'] and
         json.loads(Path(proof['Source_inverses']['path']).read_bytes()) == dict(verified=True, records=inverses), 'Whole Source inverse replay')
    need(proof['new_classes'] == len(actual['records']) and proof['root_span']['count'] == len(roots)
         and proof['root_span']['failure_roots'] == len(actual['records']) and proof['primitive_static_cells'] == len(primitives), 'Actual descriptor/storage dimensions')
    return proof, actual


def prepare(args):
    out = args.output.resolve(); need(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored Source output')
    result = project(args.current_state, args.selection); out.mkdir(parents=True)
    text, inverses, roots, primitives = render(result)
    assembly = A.save(out / 'initializers.asm', text); selection = A.save(out / 'selection.json', result)
    inverse = A.save(out / 'Source-inverses.json', dict(verified=True, records=inverses))
    need(all(A.artifact(ref['path']) == ref for ref in result['inputs']), 'Source inputs before/after equal')
    proof = dict(schema=SCHEMA, verified=True, Source_only=True, current_state=result['current_state'], namespace=result['namespace'],
        original_selection=str(args.selection.resolve()), inputs=result['inputs'], selection=selection, assembly=assembly, Source_inverses=inverse,
        new_classes=len(result['records']), reused_selected_classes=len(result['reused']), excluded=len(result['exclusions']),
        root_span=dict(symbol='boom_initializer_source_roots', count=len(roots), failure_roots=len(result['records']), new_reference_static_cells=len(roots)-len(result['records'])),
        primitive_static_cells=len(primitives), new_Java_IDs=0, namespace_modified=False, initialized_state_seeded=False,
        inherited_runtime_boundary='classes32.asm still checks kind only and ignores initializer EAX/pending-only failure; this Source does not change VM publication or EXVM',
        runtime_map_and_diagnostic_replacement_not_done=True, current_descriptor_and_root_registration_required=True,
        ML_LINK_Native_JVM_Git_executed=False, inputs_before_after_equal=True, full_game_ready=False)
    ref = A.save(out / 'verification.json', proof)
    print(json.dumps(dict(verified=True, verification=ref, assembly=assembly, new_classes=proof['new_classes'], root_span=proof['root_span'], excluded=proof['excluded'])), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--current-state', type=Path, required=True)
    parser.add_argument('--selection', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    prepare(parser.parse_args())
