"""Prepare immutable original-JAR shared-AOT acquisition data; Source only.

The separate runtime engine must perform real package/Java definition/commit.
This tool never creates a Class mirror, a definition, a loaded entry or a VM.
"""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
ABI = ROOT / 'native-config/class-shared-archive-abi.json'
DEFINITION = ROOT / '.boom/class-define-builtin-v715-a/source-d/verification.json'
CODE = ROOT / '.boom/diagnostic-startup/logging-bulk-v313-a/parallel-assembly-835848c1eb6540ebaa17bddf6804b1b0/0083.asm'
CODES = (CODE.with_name('0082.asm'), CODE)
SYMBOLS = dict(pool='boom_class_shared_archive_pool', rows='boom_class_shared_archive_rows',
    origins='boom_class_shared_archive_origins', dependencies='boom_class_shared_archive_dependencies',
    names='boom_class_shared_archive_names', definition_pool='boom_class_define_builtin_pool',
    definition_rows='boom_class_define_builtin_rows', find_pool='boom_class_loading_find_pool',
    matcher_blob='boom_class_bytes_match_bytes', root_bank='boom_normal_protection_domain_roots',
    package='boom_m111864', secure_define='boom_m56970',
    manifest='boom_class_archive_manifest', manifest_pool='boom_class_archive_manifest_pool',
    bootstrap='boom_class_define_bootstrap_root')


def need(value, message):
    if not value:
        raise ValueError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=digest))


class Inputs:
    def __init__(self):
        self.refs = {}

    def pin(self, key, value):
        ref = artifact(value['path'] if isinstance(value, dict) else value)
        if isinstance(value, dict) and 'digest' in value:
            need(all(value['digest'][k] == ref['digest'][k] for k in ('size', 'sha256')),
                 'Changed Source input: ' + key)
        need(key not in self.refs or self.refs[key] == ref, 'Conflicting input alias: ' + key)
        self.refs[key] = ref
        return Path(ref['path'])

    def read(self, key, value):
        return json.loads(self.pin(key, value).read_bytes())

    def module(self, key, file):
        path = self.pin(key, file)
        spec = importlib.util.spec_from_file_location(key, path)
        result = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(result)
        return result

    def unchanged(self):
        need(all(artifact(ref['path']) == ref for ref in self.refs.values()), 'Source inputs changed during preparation')


def save(path, value):
    raw = value if isinstance(value, bytes) else (value.encode() if isinstance(value, str)
        else (json.dumps(value, ensure_ascii=False, indent=2) + '\n').encode())
    need(not path.exists(), 'Fresh immutable Source output required: ' + str(path))
    path.write_bytes(raw)
    return artifact(path)


def procedures(path, wanted):
    result, current, lines = {}, None, []
    with Path(path).open(encoding='utf8') as stream:
        for line in stream:
            if current is None:
                match = re.match(r'^(\w+) PROC(?:\s|$)', line)
                if match and match[1] in wanted:
                    current, lines = match[1], [line]
            else:
                lines.append(line)
                if line.strip() == current + ' ENDP':
                    need(current not in result, 'Duplicate actual Source procedure')
                    result[current] = ''.join(lines)
                    current, lines = None, []
    return result


def manifest_attributes(raw):
    """Preserve the raw manifest separately; inspect unfolded Source attributes."""
    text = raw.decode('utf8').replace('\r\n', '\n').replace('\r', '\n')
    lines = []
    for line in text.split('\n'):
        if line.startswith(' '):
            need(bool(lines) and bool(lines[-1]), 'Manifest continuation needs an attribute')
            lines[-1] += line[1:]
        else:
            lines.append(line)
    result = []
    for block in '\n'.join(lines).split('\n\n'):
        if not block.strip():
            continue
        attrs = {}
        for line in block.split('\n'):
            need(': ' in line, 'Complete original manifest attribute')
            key, value = line.split(': ', 1)
            lowered = key.lower()
            need(lowered not in attrs, 'Ambiguous duplicate manifest attribute')
            attrs[lowered] = value
        result.append(attrs)
    need(bool(result) and result[0].get('manifest-version') == '1.0', 'Original manifest version')
    return result


def project_rows(definition, book, matcher_rows, matcher_blob, classes, jar_bytes, parser,
                 *, type_rows, name_rows, name_units):
    """Pure original-Class, loader, dependency and raw-byte projection."""
    need(definition['coverage'] == [0, 0, 0] and definition['new_Java_IDs'] == 0
         and definition['StatePool_initial_zero'], 'Definition qualification never seeds loaded state')
    need(book['Source_epoch'] == definition['Source_epoch'] and book['type_capacity'] == definition['type_capacity']
         and book['coverage'] == [0, 0, 0] and not book['original_classes_defined'], 'One unchanged source-generation book')
    need(len(matcher_rows) == book['row_count'] * 40 and len(book['classes']) == book['row_count'], 'Complete matcher rows')
    need(len(type_rows) == definition['type_capacity'] * 16
         and len(name_rows) == definition['name_capacity'] * 16 and len(name_units) % 2 == 0,
         'Exact current TypeRow16 and canonical NameBook dimensions')
    bycid = {row['class_id']: row for row in definition['rows']}
    need(len(bycid) == len(definition['rows']) == book['row_count'], 'One definition per matcher row')
    definition_indices = {row['class_id']: index for index, row in enumerate(definition['rows'])}
    need(list(bycid) == sorted(bycid), 'Existing DefinitionRow64 directory is CID sorted')
    source_ids, rows, deps, units, originals = set(), [], [], bytearray(), {}

    def add_name(value):
        raw = value.encode('utf-16-le', 'surrogatepass')
        offset = len(units) // 2
        units.extend(raw)
        return offset, len(raw) // 2

    with zipfile.ZipFile(io.BytesIO(jar_bytes)) as jar:
        names = jar.namelist()
        signatures = [name for name in names if name.upper().startswith('META-INF/')
            and (name.upper().endswith(('.SF', '.RSA', '.DSA', '.EC')) or name.upper().startswith('META-INF/SIG-'))]
        need(not signatures, 'This exact profile requires an unsigned original JAR')
        manifest = jar.read('META-INF/MANIFEST.MF')
        attributes = manifest_attributes(manifest)
        for index, item in enumerate(book['classes']):
            cid = item['class_id']
            row = bycid[cid]
            packed = struct.unpack_from('<4I3Q', matcher_rows, index * 40)
            need(packed == (cid, item['loader'], item['length'], 1, item['FNV64'], item['offset'], 0),
                 'Exact original matcher tuple')
            need(row['matcher_index'] == index and item['name'] == row['name']
                 and item['loader'] == row['defining_loader'], 'Matcher, definition and loader identity')
            need(struct.unpack_from('<4I', type_rows, cid * 16) ==
                 (row['name_id'], row['defining_loader'], 1, 0),
                 'Original named scalar TypeRow matches exact canonical name and loader')
            offset, length, expected_hash, reserved = struct.unpack_from('<4I', name_rows, row['name_id'] * 16)
            need(reserved == 0 and length > 0 and (offset + length) * 2 <= len(name_units), 'Complete canonical NameRow UTF16 bounds')
            canonical = name_units[offset * 2:(offset + length) * 2]
            actual_hash = 0
            for unit, in struct.iter_unpack('<H', canonical):
                actual_hash = (actual_hash * 31 + unit) & 0xffffffff
            need(actual_hash == expected_hash and canonical == item['name'].encode('utf-16-le'),
                 'Full canonical name equality; a hash is only a candidate key')
            raw = matcher_blob[item['offset']:item['offset'] + item['length']]
            need(len(raw) == item['length'] and hashlib.sha256(raw).hexdigest() == item['original_sha256']
                 == row['original_Class_SHA256'], 'Full original Class identity; hashes do not replace byte equality')
            if row['policy'] == 0:
                need(cid == definition['bootstrap_root_ClassID'] and row['defining_loader'] == 0
                     and row['parent'] == 0xffffffff and not row['dependencies'], 'Only separately qualified bootstrap root')
                continue
            need(row['policy'] == 1 and row['defining_loader'] == 2, 'This original JAR cohort admits exact App domain only')
            original = classes[cid]
            origin = original['origin']
            need(origin['loader'] == 'vanilla-application' and not origin.get('generated')
                 and origin['sha256'] == item['original_sha256'] and origin['source_id'] == item['source_id']
                 and original['name'] == row['name'], 'Exact immutable vanilla original Source origin')
            entry = origin['jar_entry']
            need(names.count(entry) == 1 and jar.read(entry) == raw, 'Exact original JAR member, no name ambiguity')
            overrides = [name for name in names if re.fullmatch(r'META-INF/versions/(\d+)/' + re.escape(entry), name)
                and 9 <= int(name.split('/')[2]) <= 21]
            need(not overrides, 'A versioned original Class requires a separate exact runtime-image profile')
            source = parser.Source(raw)
            need(source.name == row['name'] and len(source.methods) == len(original['method_ids']), 'Complete original Class declaration')
            parent = next((ident for ident, value in bycid.items() if value['name'] == source.parent), None)
            need((parent if source.parent else 0xffffffff) == row['parent'], 'Original direct superclass identity')
            interface_ids = [next((ident for ident, value in bycid.items() if value['name'] == name), None) for name in source.interfaces]
            expected_deps = ([] if parent is None else [parent]) + interface_ids
            need(None not in expected_deps and expected_deps == row['dependencies'], 'All original direct hierarchy identities are qualified')
            source_ids.add(origin['source_id'])
            name_offset, name_length = add_name(source.name.replace('/', '.'))
            package = source.name.rpartition('/')[0]
            package_offset, package_length = add_name(package.replace('/', '.'))
            first = len(deps)
            deps.extend(expected_deps)
            rows.append(dict(loader=row['defining_loader'], name_id=row['name_id'], class_id=cid, origin_index=0,
                parent=row['parent'], dependency_first=first, dependency_count=len(expected_deps),
                definition_index=definition_indices[cid], name_offset=name_offset, name_length=name_length,
                package_offset=package_offset, package_length=package_length, byte_offset=item['offset'],
                byte_length=item['length'], matcher_index=index, internal_name=source.name, package=package,
                original_Class_SHA256=item['original_sha256'], module=row['module'], runtime_package=row['runtime_package']))
            originals[cid] = (source, original)
        need(len(source_ids) == 1 and bool(rows), 'One exact immutable JAR origin in this finite Source cohort')
    rows.sort(key=lambda row: (row['loader'], row['name_id'], row['class_id']))
    need(len({(r['loader'], r['name_id']) for r in rows}) == len(rows), 'Unambiguous exact-loader/name qualification')
    return rows, deps, bytes(units), manifest, attributes, source_ids.pop(), originals


def data_assembly(model, names, symbols=None):
    symbols = {**SYMBOLS, **(symbols or {})}
    need(all(re.fullmatch(r'[A-Za-z_]\w*', value) for value in symbols.values()), 'Literal Source-owned MASM symbols')
    manifest_pools = {origin.get('manifest_pool_symbol', symbols['manifest_pool']) for origin in model['origins']}
    local_pools = set(model.get('local_manifest_pools', []))
    need(local_pools <= manifest_pools and all(re.fullmatch(r'[A-Za-z_]\w*', value) for value in manifest_pools),
         'Every origin names its own literal Manifest pool; local pools are emitted by the family producer')
    lines = ['OPTION CASEMAP:NONE']
    procedures_ = {'package', 'secure_define', 'manifest', 'bootstrap'}
    for key in ('definition_pool', 'definition_rows', 'find_pool', 'matcher_blob', 'root_bank',
                'package', 'secure_define', 'manifest', 'manifest_pool', 'bootstrap'):
        if key != 'manifest_pool' or symbols[key] not in local_pools:
            lines.append('EXTERN ' + symbols[key] + (':PROC' if key in procedures_ else ':BYTE'))
    for value in sorted(manifest_pools - local_pools - {symbols['manifest_pool']}):
        lines.append('EXTERN ' + value + ':BYTE')
    lines += ['.const', 'ALIGN 8', 'PUBLIC ' + symbols['rows'], symbols['rows'] + ' LABEL BYTE']
    for row in model['rows']:
        values = [row[key] for key in ('loader', 'name_id', 'class_id', 'origin_index', 'parent', 'dependency_first',
            'dependency_count', 'definition_index', 'name_offset', 'name_length', 'package_offset', 'package_length')]
        lines += [' DWORD ' + ','.join(map(str, values)),
            f" QWORD OFFSET {symbols['matcher_blob']}+{row['byte_offset']}",
            f" DWORD {row['byte_length']},{row['matcher_index']}",
            f" QWORD OFFSET {symbols['definition_rows']}+{row['definition_index'] * 64},0"]
    lines += ['ALIGN 8', 'PUBLIC ' + symbols['origins'], symbols['origins'] + ' LABEL BYTE']
    for origin in model['origins']:
        lines += [' DWORD ' + ','.join(map(str, [origin[key] for key in ('index', 'loader', 'PD_domain', 'flags',
            'URL_root', 'CodeSource_root', 'PD_root', 'loader_root', 'manifest_bytes')] + [0])),
            f" QWORD OFFSET {origin.get('manifest_pool_symbol', symbols['manifest_pool'])},OFFSET jsca_identity_{origin['index']},0"]
    lines += ['ALIGN 8', symbols['dependencies'] + ' LABEL DWORD', ' DWORD ' + ','.join(map(str, model['dependencies'])),
        'ALIGN 8', symbols['names'] + ' LABEL WORD']
    units = [value[0] for value in struct.iter_unpack('<H', names)]
    for offset in range(0, len(units), 16):
        lines.append(' WORD ' + ','.join(map(str, units[offset:offset + 16])))
    for origin in model['origins']:
        lines += ['ALIGN 8', f"jsca_identity_{origin['index']} LABEL BYTE"]
        identity = bytes.fromhex(origin['JAR_SHA256'] + origin['manifest_SHA256'] + origin['Source_ID_SHA256'])
        for offset in range(0, len(identity), 32):
            lines.append(' BYTE ' + ','.join(map(str, identity[offset:offset + 32])))
    lines += ['ALIGN 8', 'PUBLIC ' + symbols['pool'], symbols['pool'] + ' DWORD 04143534Ah,1,128,' + str(len(model['rows'])),
        ' DWORD ' + ','.join(map(str, [len(model['origins']), len(model['dependencies']), len(names) // 2, 1])),
        ' QWORD ' + str(model['Source_epoch']) + ',OFFSET ' + symbols['definition_pool'] + ',OFFSET ' + symbols['find_pool'],
        ' QWORD OFFSET ' + symbols['rows'] + ',OFFSET ' + symbols['origins'] + ',OFFSET ' + symbols['dependencies'],
        ' QWORD OFFSET ' + symbols['names'] + ',OFFSET ' + symbols['root_bank'] + ',OFFSET ' + symbols['package'],
        ' QWORD OFFSET ' + symbols['secure_define'] + ',OFFSET ' + symbols['manifest'] + ',OFFSET ' + symbols['bootstrap'], 'END']
    return '\n'.join(lines) + '\n'


def prepare(args):
    inputs = Inputs()
    proof = inputs.read('definition_Source', args.definition_source)
    need(proof['schema'] == 'class_define_builtin_Source_v1' and proof['verified'] and proof['Source_only']
         and proof['inputs_before_after_equal'], 'Completed exact builtin definition Source')
    inputs.pin('definition_Source_API', proof['inputs']['Source_API'])
    definition = inputs.read('definition_model', proof['outputs']['model'])
    bootstrap = inputs.read('bootstrap_Source_qualification', proof['inputs']['bootstrap_Source_qualification'])
    need(bootstrap['verified'] and bootstrap['Source_only'] and not bootstrap['definition_executed']
         and bootstrap['class_id'] == definition['bootstrap_root_ClassID']
         and bootstrap['actual_parent'] == definition['actual_parent']
         and bootstrap['Source_epoch'] == definition['Source_epoch']
         and bootstrap['all_original_Java_Code_current_linked']
         and definition['bootstrap_root_profile']['VM_root_entry_Source_qualified'],
         'Separate finite actual Object Code/layout/module qualification; no seeded definition')
    packed_rows = inputs.pin('definition_rows', proof['outputs']['rows']).read_bytes()
    row_keys = ('class_id', 'name_id', 'defining_loader', 'module', 'policy', 'parent',
        'dependency_first', 'dependency_count', 'matcher_index', 'PD_alias_owner', 'runtime_package')
    need(packed_rows == b''.join(struct.pack('<12I2Q', *[row[key] for key in row_keys], 0, 0, 0)
         for row in definition['rows']), 'Complete existing DefinitionRow64 model/binary identity')
    packed_deps = inputs.pin('definition_dependencies', proof['outputs']['dependencies']).read_bytes()
    need(packed_deps == struct.pack('<' + str(len(definition['dependencies'])) + 'I',
         *definition['dependencies']), 'Complete existing original dependency identity')
    inputs.pin('definition_data', proof['outputs']['data_assembly'])
    targets = inputs.read('target_joins', proof['inputs']['target_joins'])
    protocol = inputs.read('original_Java_protocol', proof['inputs']['original_defineClass1_protocol'])
    pd_protocol = inputs.read('PD_identity_protocol', proof['inputs']['PD_identity_protocol'])
    inputs.pin('namespace', proof['inputs']['namespace'])
    book = inputs.read('original_ByteBook', proof['inputs']['matcher_book'])
    matcher_rows = inputs.pin('original_matcher_rows', book['rows']).read_bytes()
    matcher_blob = inputs.pin('original_Class_blob', book['blob']).read_bytes()
    type_rows = inputs.pin('current_TypeRows', proof['inputs']['registry_table/type_rows']).read_bytes()
    name_rows = inputs.pin('current_NameRows', proof['inputs']['registry_table/name_rows']).read_bytes()
    name_units = inputs.pin('current_NameUTF16', proof['inputs']['registry_table/name_units']).read_bytes()
    need(proof['actual_parent'] == definition['actual_parent'] == targets['actual_parent']
         == protocol['actual_parent'] == pd_protocol['actual_parent'], 'One actual original parent graph')
    parent = inputs.read('actual_parent', definition['actual_parent'])
    composition = inputs.read('actual_composition', parent['composition'])
    objects = {str(Path(row['path']).resolve()).casefold(): row for row in composition['actual_linked_objects']}
    class_file = inputs.pin('original_Class_catalogue', protocol['original_Source_Class_plan'])
    wanted = {row['class_id'] for row in definition['rows']}
    with class_file.open(encoding='utf8') as stream:
        classes = {row['id']: row for row in map(json.loads, stream) if row['id'] in wanted}
    need(set(classes) == wanted, 'Complete finite original Class catalogue')
    parser = inputs.module('original_Class_parser', ROOT / 'scripts/verify-translation-ir.py')
    jar_path = inputs.pin('original_JAR', protocol['Json_factory']['CodeSource_archive'])
    rows, deps, names, manifest, attrs, source_id, originals = project_rows(
        definition, book, matcher_rows, matcher_blob, classes, jar_path.read_bytes(), parser,
        type_rows=type_rows, name_rows=name_rows, name_units=name_units)
    need(manifest == inputs.pin('original_manifest', protocol['Json_factory']['manifest']).read_bytes(), 'Entire original manifest byte identity')
    factory = inputs.read('original_PD_factory_model', protocol['Json_factory']['PD_factory_model'])
    factory_source = inputs.pin('original_PD_factory_Source', protocol['Json_factory']['actual_PD_factory_Source'])
    factory_object = protocol['Json_factory']['actual_PD_factory_object']
    need(objects.get(str(Path(factory_object['path']).resolve()).casefold()) == factory_object, 'Actual startup PD factory owner retained')
    inputs.pin('actual_PD_factory_COFF', factory_object)
    pd_index = protocol['Json_factory']['source_PD_domain_index']
    bindings = {binding['class_id']: binding['domain_index'] for binding in factory['bindings']}
    need(pd_index not in factory['signed_domain_indices'] and factory['groups'][pd_index]['loader'] == 'vanilla-application'
         and source_id in factory['groups'][pd_index]['source_ids'], 'Same exact unsigned original startup source-domain profile')
    actual_targets = {row['class_id']: row for row in targets['rows']}
    for row in rows:
        target = actual_targets[row['class_id']]
        need((target['name'], target['parent'], target['defining_loader'], target['module_ID'],
              target['runtime_package_ID'], target['source_PD_domain_index'], target['hidden']) ==
             (row['internal_name'], row['parent'], row['loader'], row['module'],
              row['runtime_package'], pd_index, False), 'Exact original module/package/PD/hierarchy current-target join')
        need(bindings[row['class_id']] == pd_index, 'Actual existing Class PD binding domain')
    counts = factory['domain_count'], factory['scratch_cells_per_domain'], factory['registered_root_cells']
    need(counts[2] == counts[0] * (counts[1] + 1) and counts[1] == 16, 'Existing complete startup root bank')
    root_base = pd_index * counts[1]
    roots = dict(URL_root=root_base + 2, CodeSource_root=root_base + 4,
        PD_root=counts[0] * counts[1] + pd_index, loader_root=root_base + 3)
    need(roots['PD_root'] == pd_protocol['conclusions']['Json_domain51']['registered_return_root_index'], 'Exact existing returned PD root')
    text = factory_source.read_text()
    for fragment in ('npd_arguments_' + str(pd_index) + ' QWORD', 'OFFSET npd_scratch_roots+' + str(root_base * 8),
        'mov QWORD PTR [rdi+16],rax', 'mov QWORD PTR [rdi+32],rax', 'mov QWORD PTR [rdi+24],rax',
        'call boom_m52403', 'call boom_m56362', 'call boom_m56973'):
        need(fragment in text, 'Actual original URL/CodeSource/loader/getPD root construction')
    callbacks = {}
    for uid, label in ((111864, 'package'), (111805, 'package_body'), (56970, 'secure_define')):
        join, = [value for value in protocol['actual_original_Java_Code_joins'] if value['method']['method_uid'] == uid]
        need(objects.get(str(Path(join['actual_object']['path']).resolve()).casefold()) == join['actual_object'], 'Actual original Java callback owner')
        callbacks[label] = join
        for kind in ('entry', 'body'):
            inputs.pin('callback_' + label + '_' + kind, join[kind]['Source'])
    aot = qualify_code(inputs, originals, factory, objects, args.code_source)
    manifest_source = inputs.read('Manifest_Source', args.manifest_source)
    need(manifest_source['schema'] == 'class_archive_manifest_Source_v1'
         and manifest_source['verified'] and manifest_source['Source_only']
         and manifest_source['inputs_before_after_equal']
         and manifest_source['Source_epoch'] == definition['Source_epoch']
         and manifest_source['root_cells'] == 0
         and manifest_source['root_slot_indices'] == [1, 2, 3],
         'Completed same-generation actual Manifest factory Source; roots borrowed from registered engine frame')
    need(manifest_source['inputs']['definition_Source'] == inputs.refs['definition_Source'],
         'Manifest factory and archive bind the same exact definition Source')
    need(manifest_source['manifest']['digest'] == inputs.refs['original_manifest']['digest'], 'Factory parses every exact original manifest byte')
    for key in ('pool', 'service'):
        need(manifest_source['symbols'][key] == SYMBOLS['manifest_pool' if key == 'pool' else 'manifest'], 'Exact Manifest callback symbols')
    need(manifest_source['source_archive']['digest'] == inputs.refs['original_JAR']['digest'], 'Manifest and classes from the same exact original JAR')
    for key in ('data_assembly', 'service_assembly'):
        inputs.pin('Manifest/' + key, manifest_source['outputs'][key])
    for key, ref in manifest_source.get('inputs', {}).items():
        if key in ('factory_kernel', 'factory_ABI', 'Source_producer'):
            inputs.pin('Manifest/' + key, ref)
    origin = dict(index=0, loader=2, PD_domain=pd_index, flags=1, **roots, manifest_bytes=len(manifest),
        source_id=source_id, JAR_SHA256=inputs.refs['original_JAR']['digest']['sha256'],
        manifest_SHA256=hashlib.sha256(manifest).hexdigest(), Source_ID_SHA256=hashlib.sha256(source_id.encode()).hexdigest())
    model = dict(schema='class_shared_archive_Source_model_v1', Source_only=True, actual_parent=definition['actual_parent'],
        namespace=inputs.refs['namespace'], Source_epoch=definition['Source_epoch'], rows=rows, origins=[origin],
        dependencies=deps, UTF16_units=len(names) // 2, bootstrap_root_ClassID=definition['bootstrap_root_ClassID'],
        bootstrap_Source_qualification=inputs.refs['bootstrap_Source_qualification'],
        original_package_and_Java_definition_callbacks=callbacks, AOT_Java_Code=aot,
        original_manifest_attributes=attrs, actual_row_evidence=definition['actual_row_evidence'],
        profile='immutable exact original vanilla application JAR, no transform/patch/redefinition/custom-loader admission',
        runtime_root_preconditions='actual startup complete; existing original URL/CodeSource/PD/loader roots same heap/lifetime; actual engine1024-root span registered; Manifest uses current frame slots1/2/3',
        archive_rows_are_loaded_entries=False, class_initialization_requested=False, coverage=[0, 0, 0],
        qualified_loader_domains=[2], platform_rows=0, new_Java_IDs=0, new_oop_roots_in_archive_data=0,
        Manifest_factory_separate_root_cells=0, engine_separate_registered_root_cells_required=1024,
        runtime_engine_executed=False, full_game_ready=False)
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored Source output')
    inputs.pin('Source_API', __file__)
    inputs.pin('ABI', ABI)
    assembly = data_assembly(model, names)
    inputs.unchanged()
    output.mkdir(parents=True)
    outputs = dict(model=save(output / 'model.json', model), names=save(output / 'names-utf16.bin', names),
        dependencies=save(output / 'dependencies.bin', struct.pack('<' + str(len(deps)) + 'I', *deps)),
        data_assembly=save(output / 'archive-data.asm', assembly))
    return save(output / 'verification.json', dict(schema='class_shared_archive_Source_v1', verified=True, Source_only=True,
        Source_epoch=model['Source_epoch'], actual_parent=model['actual_parent'], outputs=outputs, symbols=SYMBOLS,
        row_count=len(rows), origin_count=1, row_bytes=80, origin_bytes=64, pool_bytes=128,
        coverage=[0, 0, 0], runtime_acquisition_or_loaded_publication_executed=False, inputs=inputs.refs,
        inputs_before_after_equal=True, ML_LINK_Native_JVM_GPU_Git_executed=False, full_game_ready=False))


def qualify_code(inputs, originals, factory, objects, code_sources):
    """Reuse the finite original SourceV selection and current retained owners."""
    selection_ref, = [ref for ref in factory['inputs'] if ref['path'].endswith('bipredicate-source-v429-a\\closure.json')]
    verification_ref, = [ref for ref in factory['inputs'] if ref['path'].endswith('bipredicate-source-v429-a\\selection-verification.json')]
    wanted, methods = set(), {}
    for cid, (source, original) in originals.items():
        for uid, method in zip(original['method_ids'], source.methods):
            code = source.code(method)
            if code is None:
                continue
            wanted.update(('boom_m' + str(uid), 'boom_m' + str(uid) + '_body'))
            methods[uid] = dict(class_id=cid, name=method['name'], descriptor=method['descriptor'],
                Code_SHA256=hashlib.sha256(code['bytes']).hexdigest(), Class_SHA256=original['origin']['sha256'])
    api = inputs.module('original_Source_selection_API', ROOT / 'scripts/normal-protection-domains-assembly.py')
    selected = api.selected_facts(inputs.pin('finite_original_Source_selection', selection_ref), set(methods), set(originals))
    proof = inputs.read('original_SourceV', verification_ref)
    need(proof['verified'] and proof['closure_manifest_sha256'] == selection_ref['digest']['sha256'], 'Original SourceV exact closure')
    parallel = proof['verified_assembly_objects']['parallel_source_proof']
    need(parallel['verified'] and parallel['source_byte_preservation_verified'] and parallel['actual_COFF_verified'], 'Existing original split-Source and COFF proof')
    old_units = {Path(unit['assembly']['path']).name: unit for unit in proof['verified_assembly_objects']['units']}
    actual, owners = {}, {}
    for index, file in enumerate(code_sources):
        path = inputs.pin('actual_AOT_Source/' + str(index), file)
        owner = objects.get(str(path.with_suffix('.obj')).casefold())
        need(owner is not None, 'Finite actual AOT owner is in original linked graph')
        inputs.pin('actual_AOT_COFF/' + str(index), owner)
        old = inputs.pin('verified_original_AOT_Source/' + str(index), old_units[path.name]['assembly'])
        current_parts, old_parts = procedures(path, wanted), procedures(old, wanted)
        need(current_parts == old_parts and not (set(actual) & set(current_parts)), 'Complete finite original entry/body Source inverse')
        actual.update(current_parts)
        for name in current_parts:
            owners[name] = dict(Source=inputs.refs['actual_AOT_Source/' + str(index)], COFF=owner,
                complete_PROC_SHA256=hashlib.sha256(current_parts[name].encode()).hexdigest())
    need(set(actual) == wanted and set(selected['methods']) == set(methods)
         and selected['classes'] == set(originals), 'Every admitted original Java Code body has current retained owner')
    for uid, row in methods.items():
        fact = selected['methods'][uid]
        need((fact['class_id'], fact['code_sha256'], fact['source_sha256']) ==
             (row['class_id'], row['Code_SHA256'], row['Class_SHA256']), 'Exact original Java Code/Class selection')
        row['entry'] = owners['boom_m' + str(uid)]
        row['body'] = owners['boom_m' + str(uid) + '_body']
    return dict(methods=methods, count=len(methods), complete_finite_original_Code_current_linked=True,
        original_SourceV_global_closure_complete=proof['source_closure_complete'],
        scope='Only admitted original Class Java Code bodies; no claim about global method execution/completion')


def validate(source_ref):
    """Read an existing handoff and replay its complete small data translation unit."""
    inputs = Inputs()
    proof = inputs.read('Source_verification', source_ref)
    need(proof['schema'] == 'class_shared_archive_Source_v1' and proof['verified'] and proof['Source_only']
         and proof['inputs_before_after_equal'] and proof['coverage'] == [0, 0, 0]
         and not proof['runtime_acquisition_or_loaded_publication_executed'], 'Frozen Source-only archive qualification')
    for key, ref in proof['inputs'].items():
        inputs.pin(key, ref)
    for key, ref in proof['outputs'].items():
        inputs.pin('output/' + key, ref)
    model = inputs.read('model', proof['outputs']['model'])
    names = inputs.pin('names', proof['outputs']['names']).read_bytes()
    deps = inputs.pin('dependencies', proof['outputs']['dependencies']).read_bytes()
    need(model['schema'] == 'class_shared_archive_Source_model_v1' and model['coverage'] == [0, 0, 0]
         and not model['archive_rows_are_loaded_entries'] and not model['class_initialization_requested']
         and model['Source_epoch'] == proof['Source_epoch'] and model['actual_parent'] == proof['actual_parent'],
         'Same immutable Source generation and non-loading data semantics')
    need(len(names) == model['UTF16_units'] * 2 and deps == struct.pack('<' + str(len(model['dependencies'])) + 'I',
         *model['dependencies']), 'Whole small name/dependency binary replay')
    assembly = inputs.pin('assembly', proof['outputs']['data_assembly']).read_bytes()
    need(assembly == data_assembly(model, names, proof['symbols']).encode(), 'Complete archive data ASM replay')
    need((proof['row_count'], proof['origin_count'], proof['row_bytes'], proof['origin_bytes'], proof['pool_bytes']) ==
         (len(model['rows']), len(model['origins']), 80, 64, 128), 'Exact table dimensions')
    return proof, model


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--definition-source', type=Path, default=DEFINITION)
    parser.add_argument('--manifest-source', type=Path, required=True)
    parser.add_argument('--code-source', type=Path, action='append')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.code_source = args.code_source or list(CODES)
    print(json.dumps(prepare(args)), flush=True)
