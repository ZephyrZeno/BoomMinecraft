"""Select original abstract declarations separately from executable SourceV.

This Source-only supplement adds no Java body, ID, runtime state or root. A
Class containing any Code or native method cannot use this selection domain.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
SCHEMA = 'original_abstract_declaration_selection_supplement_v1'
DEFAULT = ROOT / '.boom/class-archive-family-v720-a/source-c/archive-source/verification.json'


def need(value, message):
    if not value:
        raise ValueError(message)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def declaration_inventory(catalogue, raw, compiler, parser, *, structural=False):
    """Check the complete original inventory, never just a requested method."""
    source = parser.Source(raw)
    digest = hashlib.sha256(raw).hexdigest()
    need(compiler['class_id'] == catalogue['id'], 'Original compiler ClassID')
    need(digest == catalogue['origin']['sha256'] == compiler['source_sha256'], 'Original Class/shard SHA256')
    need(source.name == catalogue['name'] == compiler['name'] and source.access == catalogue['access'], 'Original Class identity/access')
    need(not source.access & 0x8000 and (structural or source.access & 0x600 == 0x600),
         'Original Class declaration, or strict original abstract interface')
    need(len(source.methods) == len(catalogue['method_ids']) == len(compiler['methods']), 'Whole original/shard method inventory')
    methods = []
    for slot, (uid, original, emitted) in enumerate(zip(catalogue['method_ids'], source.methods, compiler['methods'])):
        code = source.code(original)
        if not structural:
            need(code is None and not any(name == 'Code' for name, _ in original['attrs']), 'Declaration cannot have Code')
            need(original['access'] & 0x400 and not original['access'] & 0x100, 'Every declaration must be abstract and non-native')
            need(original['name'] not in ('<init>', '<clinit>'), 'No initializer in declaration supplement')
        need((emitted['id'], emitted['name'], emitted['descriptor']) == (uid, original['name'], original['descriptor']), 'Exact original declaration UID/slot/descriptor')
        if code is None:
            need(emitted['stage'] == 'declaration' and emitted['code_sha256'] is None
                 and emitted['operand_verified'] is False and emitted['assembly_emitted'] is False
                 and emitted['assembly_unit'] is None and emitted['diagnostic'] is None
                 and emitted['references'] == [] and emitted['bindings'] == [], 'Actual compiler declaration has no executable backend')
        else:
            need(structural and not original['access'] & 0x500
                 and emitted['code_sha256'] == hashlib.sha256(code['bytes']).hexdigest(),
                 'Every original Java Code identity is retained; its execution is not admitted by structural selection')
        methods.append(dict(method_id=uid, slot=slot, name=original['name'], descriptor=original['descriptor'],
            access=original['access'], Code_present=code is not None, native=bool(original['access'] & 0x100), compiler=emitted,
            attributes=[dict(name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest()) for name, data in original['attrs']]))
    fields = [dict(field, constant_symbol=(source.symbol(field['constant_value']) if field['constant_value'] is not None else None)) for field in source.fields]
    return source, methods, fields


def normal_rows(path, wanted):
    """One stream of the existing NMTH Source; retain only finite declarations."""
    ranges, rows, names, targets, payloads = {}, {}, {}, set(), {}
    section, index, block, current = None, 0, [], None
    with Path(path).open(encoding='utf8') as stream:
        for line in stream:
            if line == 'normal_method_ranges LABEL BYTE\n':
                section, index = 'ranges', 0
                continue
            if line == 'normal_method_rows LABEL BYTE\n':
                section, index = 'rows', 0
                targets = {i for first, count, _, _ in ranges.values() for i in range(first, first + count)}
                continue
            if section == 'ranges':
                match = re.fullmatch(r' DWORD (\d+),(\d+),(\d+),(\d+)\n', line)
                if match:
                    if index in wanted:
                        ranges[index] = list(map(int, match.groups()))
                    index += 1
                continue
            if section == 'rows':
                if line.startswith((' DWORD ', ' QWORD ')):
                    row_index, part = divmod(index, 16)
                    if row_index in targets:
                        block.append(line)
                        if part == 15:
                            rows[row_index], block = ''.join(block), []
                    index += 1
                    continue
                section = 'payloads'
            if section == 'payloads':
                typed = re.fullmatch(r'normal_method_(\d+)_(params|exceptions) DWORD ([0-9,]+)\n', line)
                if typed and int(typed[1]) in targets:
                    payloads[int(typed[1]), typed[2]] = list(map(int, typed[3].split(',')))
                match = re.fullmatch(r'normal_method_(\d+)_name LABEL BYTE\n', line)
                if match:
                    current = int(match[1]) if int(match[1]) in targets else None
                    if current is not None:
                        names[current] = bytearray()
                elif line.startswith(' BYTE ') and current is not None:
                    names[current].extend(int(value) for value in line.strip()[5:].split(','))
                else:
                    current = None
    need(set(ranges) == wanted and set(rows) == targets and set(names) == targets, 'Complete finite NMTH declaration ranges/rows/names')
    return ranges, rows, {i: bytes(value) for i, value in names.items()}, payloads


def metadata_declaration(catalogue, methods, type_record, type_row, jcls_source, mhrm_source,
                         mhrm_range, normal_range, rows, names, payloads, method_facts, *, structural=False):
    cid = catalogue['id']
    nameid, loader, flags, reserved = type_row
    jl, ml = jcls_source.splitlines(), mhrm_source.splitlines()
    j = list(map(int, jl[1].strip()[6:].split(',')))
    m = list(map(int, ml[0].strip()[6:].split(',')))
    need(nameid != 0xffffffff and (loader, flags, reserved) == (2, 1, 0), 'Current named application TypeRow')
    interface = bool(catalogue['access'] & 0x200)
    need(type_record['id'] == cid and type_record['kind'] == (2 if interface else 1)
         and (structural or interface) and type_record['name'] == catalogue['name']
         and type_record['source_sha256'] == catalogue['origin']['sha256']
         and type_record['defining_loader'] == catalogue['origin']['loader'], 'Exact original TYPE interface identity')
    need(jl[0].strip() == 'QWORD OFFSET boom_t' + str(cid) and jl[2].strip() == 'QWORD 0'
         and j[1] == (0xffffffff if interface else type_record['parent_component'])
         and j[2] == m[2] == loader and not j[4] & 2
         and j[5] == m[1] == catalogue['access'] and m[0] == type_record['parent_component'], 'Actual JCLS/MHRM interface declarations')
    ids = catalogue['method_ids']
    need(not ids or ids == list(range(ids[0], ids[0] + len(ids))), 'Original whole method UID range is contiguous')
    need(mhrm_range == ([ids[0], len(ids)] if ids else [0, 0]), 'Actual MHRM original method UID range')
    normal = [method for method in methods if method['name'] not in ('<init>', '<clinit>')]
    first, count, status, zero = normal_range
    need(count == len(normal) and status == 1 and zero == 0, 'Actual NMTH complete original normal-method declaration range')
    result = []
    for ordinal, method in enumerate(normal):
        slot, index = method['slot'], first + ordinal
        lines = rows[index].splitlines()
        head = list(map(int, lines[0].strip()[6:].split(',')))
        need(head == [cid, slot, method['access'] & 0x1dff, len(method['parameter_types'])], 'NMTH declaration owner/slot/modifiers/parameter count')
        parameters = [value if value is not None else 0xffffffff for value in method['parameter_types']]
        exceptions = [value if value is not None else 0xffffffff for value in method['exception_types']]
        pointer = lambda kind, values: f'OFFSET normal_method_{index}_{kind}' if values else '0'
        need(lines[1].strip() == 'QWORD ' + pointer('params', parameters) + ',' + pointer('exceptions', exceptions)
             and payloads.get((index, 'params'), []) == parameters
             and payloads.get((index, 'exceptions'), []) == exceptions, 'Actual NMTH descriptor parameter/exception TYPE payloads')
        unavailable = any(value is None for value in method['parameter_types'] + method['exception_types'] + [method['return_type']])
        need(list(map(int, lines[2].strip()[6:].split(','))) == [len(exceptions), int(unavailable)], 'Actual NMTH exception count/unavailable flag')
        backend = lines[15].strip()
        need(lines[3].strip() == f'QWORD OFFSET normal_method_{index}_name'
             and (backend == 'QWORD 0' or structural and re.fullmatch(r'QWORD OFFSET [A-Za-z_][A-Za-z_0-9]*', backend)),
             'Actual NMTH declaration name and preserved backend (not executable admission)')
        need(not method['access'] & 0x400 or backend == 'QWORD 0', 'Abstract declaration has no executable backend')
        length = int(lines[4].strip()[6:].split(',')[0])
        need(int(lines[4].strip()[6:].split(',')[1]) == (method['return_type'] if method['return_type'] is not None else 0xffffffff), 'Actual NMTH descriptor return TYPE')
        need(method_facts[method['method_id']] == 0, 'Original application declaration is not trusted CallerSensitive')
        need(length * 2 == len(names[index]) and names[index].decode('utf-16-le', 'surrogatepass') == method['name'], 'Whole actual declaration name')
        result.append(dict(**method, NMTH_record=index, NMTH_row_offset=index * 144,
            NMTH_backend_offset=index * 144 + 136, NMTH_backend=(0 if backend == 'QWORD 0' else backend), NMTH_Source=rows[index],
            NMTH_parameter_payload=parameters, NMTH_exception_payload=exceptions, MHRM_CallerSensitive=0))
    if structural:
        result = sorted(result + [dict(method, NMTH_record=None, normal_method_view=False)
            for method in methods if method['name'] in ('<init>', '<clinit>')], key=lambda value: value['slot'])
    return dict(class_id=cid, name=catalogue['name'], original_Class_SHA256=catalogue['origin']['sha256'],
        access=catalogue['access'], original_method_ids=ids, methods=result, TYPE=type_record,
        TypeRow16=list(type_row), JCLS_Row48_Source=jcls_source, MHRM_ClassRows64_Source=mhrm_source,
        MHRM_method_range=mhrm_range, NMTH_range=normal_range,
        interface_reflection_parent=j[1], VM_Classfile_parent=type_record['parent_component'])


def project(args, *, structural=False, schema=SCHEMA):
    original_jar = getattr(args, 'original_jar', None)
    A = module('declaration_archive', ROOT / 'scripts/class-shared-archive-source.py')
    F = module('declaration_family', ROOT / ('.boom/class-declaration-admission-v721-a/selector-before/class-archive-family-source.py'
        if original_jar is not None else 'scripts/class-archive-family-source.py'))
    X = A.Inputs()
    X.pin('Source_API', __file__)
    X.pin('ABI', ROOT / 'native-config/class-declaration-source-abi.json')
    X.pin('family_API', F.__file__)
    archive = X.read('archive_Source', args.archive_source)
    definition = X.read('definition_Source', archive['inputs']['definition_Source'])
    model = X.read('definition_model', definition['outputs']['model'])
    protocol = X.read('original_protocol', definition['inputs']['original_defineClass1_protocol'])
    targets = X.read('target_joins', definition['inputs']['target_joins'])
    summary = X.read('original_summary', definition['inputs']['original_Source_summary'])
    namespace = X.read('namespace', definition['inputs']['namespace'])
    parent = X.read('actual_parent', definition['actual_parent'])
    composition = X.read('composition', parent['composition'])
    metadata = X.read('metadata', parent['metadata_candidate'])
    objects = {str(Path(ref['path']).resolve()).casefold(): ref for ref in composition['actual_linked_objects']}
    factory = X.read('PD_factory', protocol['Json_factory']['PD_factory_model'])
    for suffix, key in [('closure.json', 'original_selection'), ('selection-verification.json', 'original_SourceV')]:
        ref, = [ref for ref in factory['inputs'] if 'bipredicate-source-v429-a' in ref['path'] and ref['path'].endswith(suffix)]
        X.pin(key, ref)
    sourcev = json.loads(Path(X.refs['original_SourceV']['path']).read_bytes())
    need(sourcev['verified'] and sourcev['closure_manifest_sha256'] == X.refs['original_selection']['digest']['sha256'], 'Exact original executable SourceV binding')
    P = X.module('Class_parser', ROOT / 'scripts/verify-translation-ir.py')
    N = X.module('normal_Method_Source_API', ROOT / 'scripts/normal-methods-source.py')
    X.pin('normal_Method_descriptor_resolver_API', ROOT / 'scripts/constructor-provider-source.py')
    H = X.module('original_hierarchy_API', ROOT / 'scripts/verify-batch-metadata.py')
    with X.pin('catalogue', protocol['original_Source_Class_plan']).open(encoding='utf8') as stream:
        classes = {row['id']: row for row in map(json.loads, stream)}
    origin = classes[args.base_class]['origin']['source_id']
    origin_binding = None
    if original_jar is not None:
        need(classes[args.base_class]['origin']['loader'] == 'vanilla-application'
             and not classes[args.base_class]['origin'].get('generated'), 'Original application source base Class required')
        lock_api = X.module('original_lock_identity_API', ROOT / 'scripts/normal-protection-domains-source.py')
        lock = X.read('original_server_lock', getattr(args, 'server_lock', ROOT / '.boom/locks/server.json'))
        need(lock['schema'] == 1 and lock['side'] == 'server' and lock['game_version'] == '1.21.1'
             and lock['java']['major'] == 21 and lock_api.lock_identity(lock) == lock['fingerprint']
             and lock['fingerprint'] == summary['input_fingerprint'], 'Original server lock/IR namespace identity')
        need(len(lock['classpath']) == len(set(lock['classpath'])) and origin in lock['classpath'], 'Unique original classpath source')
        locked, = [row for row in lock['files'] if row['id'] == origin]
        need(locked['role'] in ('library', 'server-game') and Path(locked['path']).resolve() == Path(original_jar).resolve(),
             'Selected original JAR role and resolved path must equal its server lock entry')
        jar_path = X.pin('original_JAR', locked)
        group = {row['class_id']: row['domain_index'] for row in factory['bindings']}
        domains = {group[cid] for cid, row in classes.items() if row['origin']['source_id'] == origin
            and row['origin']['loader'] == 'vanilla-application' and cid in group}
        need(len(domains) == 1, 'One existing Source PD domain for the original JAR')
        domain, = domains
        need(all(cid in group and group[cid] == domain for cid, row in classes.items()
             if row['origin']['source_id'] == origin and row['origin']['loader'] == 'vanilla-application'),
             'Every original JAR Class retains the same complete Source PD binding')
        recipe = factory['groups'][domain]
        need(recipe['domain_index'] == domain and recipe['loader'] == 'vanilla-application'
             and origin in recipe['source_ids']
             and Path(recipe['code_source']['archive']['path']).resolve() == jar_path
             and recipe['code_source']['archive']['digest']['sha256'] == locked['digest']['sha256'],
             'Original JAR and existing PD CodeSource recipe identity')
        origin_binding = dict(original_server_lock=X.refs['original_server_lock'], input_fingerprint=lock['fingerprint'],
            source_id=origin, role=locked['role'], classpath_index=lock['classpath'].index(origin),
            original_JAR=X.refs['original_JAR'], PD_factory_model=X.refs['PD_factory'],
            source_PD_domain_index=domain, original_CodeSource=recipe['code_source'],
            runtime_PD_constructed_claimed=False, dependency_loading_claimed=False)
    else:
        jar_path = X.pin('original_JAR', protocol['Json_factory']['CodeSource_archive'])
    candidates, raw, rejected = {}, {}, []
    with zipfile.ZipFile(jar_path) as jar:
        entries = jar.namelist()
        need(not any(name.upper().startswith('META-INF/') and name.upper().endswith(('.SF', '.RSA', '.DSA', '.EC')) for name in entries), 'Unsigned fixed original archive')
        if origin_binding is not None:
            need(entries.count('META-INF/MANIFEST.MF') <= 1, 'Unambiguous original JAR Manifest')
            manifest = jar.read('META-INF/MANIFEST.MF') if 'META-INF/MANIFEST.MF' in entries else None
            origin_binding['original_Manifest'] = (dict(jar_entry='META-INF/MANIFEST.MF', size=len(manifest),
                sha256=hashlib.sha256(manifest).hexdigest(), original_bytes_hex=manifest.hex()) if manifest is not None else None)
        for cid, row in classes.items():
            if row['origin']['source_id'] != origin or row['origin']['loader'] != 'vanilla-application':
                continue
            need(entries.count(row['origin']['jar_entry']) == 1, 'Unambiguous selected original Class JAR entry')
            data = jar.read(row['origin']['jar_entry'])
            source = P.Source(data)
            if structural or source.access & 0x600 == 0x600 and all(source.code(method) is None for method in source.methods):
                candidates[cid], raw[cid] = row, data
    wanted = set(candidates)
    need(wanted, 'Original abstract declaration candidates')
    compiler = {}
    shards = {row['id']: row for row in summary['shards']}
    for shard in sorted({cid // 256 for cid in wanted}):
        with zipfile.ZipFile(X.pin('compiler_shard/' + str(shard), shards[shard]['zip'])) as z:
            for cid in sorted(wanted):
                if cid // 256 == shard:
                    compiler[cid] = json.loads(z.read(f'classes/{cid:06}.json'))
    type_rows = X.pin('TypeRows', definition['inputs']['registry_table/type_rows']).read_bytes()
    with zipfile.ZipFile(X.pin('TYPE_index', targets['original_TYPE_index'])) as z:
        types = {row['id']: row for row in map(json.loads, z.open('types.jsonl')) if row['id'] in wanted}
        runtime_rows = ({row['type_id']: row for row in map(json.loads, z.open('runtime.jsonl')) if row['type_id'] in wanted}
            if origin_binding is not None else None)
    layouts = None
    if origin_binding is not None:
        with X.pin('original_packed_layout_table', summary['layouts']).open(encoding='utf8') as stream:
            layouts = {row['class_id']: row for row in map(json.loads, stream) if row['class_id'] in wanted}
    with zipfile.ZipFile(X.pin('descriptor_TYPE_index', summary['runtime_metadata']['index'])) as z:
        descriptor_types = { (row['defining_loader'], row['name']): row['id'] for row in map(json.loads, z.open('types.jsonl')) }
    lookup, _, _, _ = H.source_model(list(classes.values()))
    def resolve(descriptor):
        rank = len(descriptor) - len(descriptor.lstrip('['))
        base = descriptor[rank:]
        if base.startswith('L') and base.endswith(';'):
            ident = lookup('vanilla-application', base[1:-1])
            defining = classes[ident]['origin']['loader'] if ident is not None else None
            name = descriptor if rank else base[1:-1]
        else:
            need(base in 'ZBCSIJFDV' and (not rank or base != 'V'), 'Original declaration primitive descriptor')
            defining, name = 'bootstrap', descriptor if rank else base
        return descriptor_types.get((defining, name))
    with zipfile.ZipFile(X.pin('class_state_index', summary['class_state']['index'])) as z:
        states = {row['class_id']: row for row in map(json.loads, z.open('classes.jsonl')) if row['class_id'] in wanted}
    jtext = X.pin('actual_JCLS_Source', targets['actual_JCLS_assembly']).read_text()
    mtext = X.pin('actual_MHRM_Source', targets['actual_MHRM_assembly']).read_text()
    for key in ('actual_JCLS_object', 'actual_MHRM_object'):
        ref = targets[key]
        need(objects.get(str(Path(ref['path']).resolve()).casefold()) == ref, 'Current actual metadata object binding')
        X.pin(key, ref)
    jrows = F.table_rows(jtext, 'boom_java_class_records LABEL BYTE', 3, wanted)
    mrows = F.table_rows(mtext, 'mhmm_classes LABEL BYTE', 4, wanted)
    mranges = F.table_rows(mtext, 'mhmm_class_method_ranges LABEL DWORD', 1, wanted)
    facts = []
    fact_source = mtext.split('mhmm_method_facts LABEL BYTE\n', 1)[1].split('mhmm_namespace_types LABEL DWORD\n', 1)[0]
    for line in fact_source.splitlines():
        if line.startswith(' BYTE '):
            facts.extend(map(int, line.strip()[5:].split(',')))
    del jtext, mtext
    unit, = [unit for unit in metadata['units'] if unit['role'] == 'normal-Methods-capacity']
    need(objects.get(str(Path(unit['object']['path']).resolve()).casefold()) == unit['object'], 'Current complete NMTH owner binding')
    X.pin('actual_NMTH_object', unit['object'])
    nranges, nrows, nnames, payloads = normal_rows(X.pin('actual_NMTH_Source', unit['assembly']), wanted)
    records = []
    for cid in sorted(wanted):
        try:
            need(cid in types and cid in states, 'Original Class TYPE and class-state metadata must both exist')
            row, data = candidates[cid], raw[cid]
            source, methods, fields = declaration_inventory(row, data, compiler[cid], P, structural=structural)
            _, _, original_methods = N.original_methods(data)
            for method, original in zip(methods, original_methods):
                parameters, returns = N.descriptor_types(method['descriptor'])
                need((original['name'], original['descriptor'], original['slot']) == (method['name'], method['descriptor'], method['slot']), 'Original reflection descriptor inventory')
                method.update(parameter_descriptors=parameters, parameter_types=list(map(resolve, parameters)),
                    return_descriptor=returns, return_type=resolve(returns), exception_names=original['exceptions'],
                    exception_types=[resolve('L' + name + ';') for name in original['exceptions']])
            state = states[cid]
            need(state['source_sha256'] == row['origin']['sha256'] and state['name'] == row['name']
                 and state['access'] == row['access'] and (structural or state['initializer'] is None and state['diagnostic'] is None),
                 'Original declaration class-state identity; structural selection does not initialize a class')
            if structural:
                initializers = [method for method in methods if method['name'] == '<clinit>']
                need(len(initializers) <= 1 and bool(initializers) == (state['initializer'] is not None),
                     'Whole original initializer inventory is preserved')
                if initializers:
                    init = initializers[0]
                    need(state['initializer']['method'] == init['method_id']
                         and state['initializer']['code_sha256'] == init['compiler']['code_sha256'], 'Original initializer UID and Code SHA')
            state_fields = [field for field in fields if field['access'] & 8] if structural else fields
            need(len(state['fields']) == len(state_fields) and all((a['name'], a['descriptor'], a['access'], a['constant']) ==
                 (b['name'], b['descriptor'], b['access'], b['constant_value']) for a, b in zip(state['fields'], state_fields)),
                 'Complete original static-field/ConstantValue inventory')
            record = metadata_declaration(row, methods, types[cid], struct.unpack_from('<4I', type_rows, cid * 16),
                jrows[cid], mrows[cid], list(map(int, mranges[cid].strip()[6:].split(','))), nranges[cid], nrows, nnames, payloads, facts,
                structural=structural)
            record.update(original_fields=fields, original_class_state=state, compiler_shard=X.refs['compiler_shard/' + str(cid // 256)],
                runtime_initialization_executed=False, ConstantValue_initialized_claimed=False)
            if origin_binding is not None:
                layout = layouts[cid]
                need(layout['source_sha256'] == row['origin']['sha256'] and layout['name'] == row['name']
                     and layout['defining_loader'] == row['origin']['loader'], 'Original packed layout identity')
                if types[cid]['kind'] == 1:
                    rt = runtime_rows[cid]
                    need(layout['candidate'] is not None and rt['payload_bytes'] == layout['candidate']['payload_bytes']
                         and rt['reference_prefix'] == layout['candidate']['reference_prefix'], 'Original instance layout and RTYP dimensions')
                record['original_packed_layout'] = layout
                record['original_RTYP'] = runtime_rows.get(cid)
                record['instance_allocation_admitted'] = False
                record['source_PD_domain_index'] = origin_binding['source_PD_domain_index']
                record['origin_loader'] = 'vanilla-application'
            records.append(record)
        except ValueError as error:
            rejected.append(dict(class_id=cid, name=candidates[cid]['name'], reason=str(error)))
    selection = dict(schema=schema, Source_epoch=model['Source_epoch'], namespace=X.refs['namespace'],
        origin_source_id=origin, records=records, excluded=rejected)
    if origin_binding is not None:
        selection['original_origin_binding'] = origin_binding
    return A, X, model, namespace, selection


def prepare(args):
    A, X, model, namespace, selection = project(args)
    records, rejected = selection['records'], selection['excluded']
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored declaration Source output')
    output.mkdir(parents=True)
    selected = A.save(output / 'declaration-selection.json', selection)
    X.unchanged()
    return A.save(output / 'verification.json', dict(schema=SCHEMA, verified=True, Source_only=True,
        Source_epoch=model['Source_epoch'], namespace=X.refs['namespace'], type_capacity=namespace['type_capacity'],
        origin_source_id=selection['origin_source_id'], base_ClassID=args.base_class,
        original_selection=X.refs['original_selection'], original_SourceV=X.refs['original_SourceV'],
        outputs=dict(selection=selected), selected_declaration_classes=[record['class_id'] for record in records],
        selected_abstract_declarations=sum(len(record['methods']) for record in records), exclusions=rejected,
        declaration_selection_domain='Original whole-Class abstract/non-native declarations; not executable SourceV membership',
        old_SourceV_changed=False, Code_admitted=False, native_admitted=False, backend_emitted=False,
        runtime_initialization_executed=False, loaded_state_seeded=False, new_Java_IDs=0, root_cells=0,
        coverage=[0, 0, 0], ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False,
        inputs=X.refs, inputs_before_after_equal=True))


def validate(path, *, namespace, epoch, closure, sourcev, origin, classes, raw):
    """Consume the separate declaration domain with exact current input pins."""
    A = module('declaration_validate_archive', ROOT / 'scripts/class-shared-archive-source.py')
    X = A.Inputs()
    proof = X.read('declaration_supplement', path)
    need(proof['schema'] == SCHEMA and proof['verified'] and proof['Source_only']
         and proof['namespace'] == namespace and proof['Source_epoch'] == epoch
         and proof['original_selection'] == closure and proof['original_SourceV'] == sourcev
         and proof['origin_source_id'] == origin and not proof['Code_admitted'] and not proof['native_admitted']
         and not proof['backend_emitted'] and not proof['old_SourceV_changed'] and proof['coverage'] == [0, 0, 0],
         'Exact declaration selection domain/namespace/epoch/executable selection binding')
    selection = X.read('selection', proof['outputs']['selection'])
    need(selection['schema'] == SCHEMA and selection['namespace'] == namespace and selection['Source_epoch'] == epoch,
         'Exact declaration records namespace/epoch')
    # Reopen the real compiler shards and current TYPE/JCLS/MHRM/NMTH sources.
    # The selection record is compared with that projection; its own embedded
    # compiler/Source strings are never used as the validating authority.
    _, actual_inputs, _, _, expected = project(argparse.Namespace(
        archive_source=Path(proof['inputs']['archive_Source']['path']), base_class=proof['base_ClassID'],
        original_jar=(Path(proof['inputs']['original_JAR']['path']) if 'original_server_lock' in proof['inputs'] else None),
        server_lock=Path(proof['inputs']['original_server_lock']['path']) if 'original_server_lock' in proof['inputs'] else ROOT / '.boom/locks/server.json'))
    need(actual_inputs.refs == proof['inputs'] and selection == expected,
         'Declaration records equal the complete actual shard/metadata Source projection')
    actual_inputs.unchanged()
    result = {}
    for record in selection['records']:
        cid = record['class_id']
        need(cid not in result and cid in classes and cid in raw, 'Unique original same-origin declaration Class')
        need(classes[cid]['name'] == record['name'] and classes[cid]['origin']['source_id'] == origin
             and classes[cid]['origin']['loader'] == 'vanilla-application'
             and classes[cid]['origin']['sha256'] == record['original_Class_SHA256'] == hashlib.sha256(raw[cid]).hexdigest()
             and classes[cid]['method_ids'] == record['original_method_ids'], 'Family and supplemental original Class identity')
        result[cid] = record
    need(sorted(result) == proof['selected_declaration_classes'], 'Complete declaration selected Class inventory')
    return proof, result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive-source', type=Path, default=DEFAULT)
    parser.add_argument('--base-class', type=int, default=51029)
    parser.add_argument('--original-jar', type=Path)
    parser.add_argument('--server-lock', type=Path, default=ROOT / '.boom/locks/server.json')
    parser.add_argument('--output', type=Path, required=True)
    print(json.dumps(prepare(parser.parse_args())), flush=True)
