"""Qualify original platform JRT classes independently of application JARs.

This is build-time metadata, not a class loader. Definition rows keep policy1;
neither a nonnull ProtectionDomain recipe nor compiled Java Code constitutes
a published class. A runtime implementation must still define the original
class, retain it in its real loader, and commit the normal definition ledger.
The first profile deliberately requires separately qualified bootstrap parents.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re
import struct


def load(name):
    spec = importlib.util.spec_from_file_location('runtime_module_' + name,
        Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


Q = load('bootstrap-original-class-source')
D, I, need = Q.D, Q.I, Q.need
M = load('refresh-named-module-batch')
PROFILE = 'original-platform-runtime-module-bootstrap-parents-v1'
metadata, METADATA_INVERSE = I.project(D.metadata_declaration, [
    ('(loader, flags, reserved) == (2, 1, 0)', '(loader, flags, reserved) == (1, 1, 0)'),
    ("method_facts[method['method_id']] == 0", "method_facts[method['method_id']] == method['CallerSensitive']"),
    ('MHRM_CallerSensitive=0', "MHRM_CallerSensitive=method['CallerSensitive']")], {})


def origin_profile(catalogue, *, module_info, module_key, catalog, snapshot, factory):
    """Join locked Class bytes, ModulePackages and the normal JRT PD recipe."""
    origin, cid = catalogue['origin'], catalogue['id']
    source = origin.get('source_id')
    need(origin.get('loader') == 'platform' and isinstance(source, str)
        and source.startswith('jdk:') and not origin.get('generated')
        and not origin.get('transformed'), 'Original untransformed platform JRT class required')
    module = source[4:]
    need(re.fullmatch(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*', module)
        and module != 'java.base', 'Exact named platform runtime module required')
    need(catalog['input_fingerprint'] == snapshot['input_fingerprint']
        and catalog['module_snapshot_fingerprint'] == snapshot['fingerprint']
        and catalog['image'] == snapshot['image'], 'One locked runtime image and module snapshot required')
    need(catalog['classes'].get(catalogue['name'].replace('/', '.')) == origin
        and origin['binary_name'] == catalogue['name'].replace('/', '.')
        and origin['jar_entry'] == module + '/' + catalogue['name'] + '.class'
        and origin['java_class_major'] == 65, 'Complete locked original Class identity required')
    need(type(module_key['id']) is int and 0 < module_key['id'] < 128
        and module_key == dict(id=module_key['id'], name=module, loader=1)
        and snapshot['graph']['resolved'][module]['loader'] == 'platform',
        'Existing static named JCLS module and actual platform resolution required')
    path = Path(module_info)
    module_bytes = path.read_bytes()
    module_sha = hashlib.sha256(module_bytes).hexdigest()
    locked = snapshot['modules'][module]
    descriptor = M.descriptor(path)
    need(module_bytes[6:8] == b'\0A' and module_sha == locked['sha256'] and descriptor['name'] == module
        and all(value == locked['descriptor'][key] for key, value in descriptor.items()),
        'Complete original module-info bytes and descriptor required')
    packages = descriptor['packages']
    package = catalogue['name'].rpartition('/')[0]
    need(packages and len(packages) == len(set(packages)) and package in packages
        and catalog['packages'].get(package) == dict(module=module, loader='platform'),
        'Original ModulePackages and locked package owner required')
    count, scratch = factory['domain_count'], factory['scratch_cells_per_domain']
    need(type(count) is int and 0 < count <= 1048576 and scratch == 16
        and len(factory['groups']) == count and factory['registered_root_cells'] == count * 17,
        'Complete original factory root-bank dimensions required')
    bindings = [row for row in factory['bindings'] if row['class_id'] == cid]
    need(len(bindings) == 1, 'Exactly one existing nonnull PD factory binding required')
    index = bindings[0]['domain_index']
    need(type(index) is int and 0 <= index < count, 'Bounded original PD return slot required')
    group = factory['groups'][index]
    need(group['domain_index'] == index and group['loader'] == 'platform'
        and group['status'] == 'normal_loader_domain_recipe'
        and group['source_ids'] == [source] and cid in group['original_class_ids']
        and group['default_null_binding_allowed'] is False
        and group['binding_action'] == 'materialize_nonnull_domain',
        'Original platform domain recipe, never a bootstrap/null substitute, required')
    need(group['code_source'] == dict(kind='runtime_module', location='jrt:/' + module,
        module=module, runtime_image=catalog['image'], signer_ids=[], signer_state='locked_runtime_image'),
        'Exact locked JRT CodeSource, not an application JAR origin, required')
    return dict(profile=PROFILE, class_id=cid, name=catalogue['name'],
        original_Class_SHA256=origin['sha256'], source_id=source,
        loader=1, module=module_key['id'], module_name=module,
        original_module_info_SHA256=module_sha, descriptor=descriptor,
        runtime_image=copy.deepcopy(catalog['image']), PD_domain_index=index,
        PD_root_index=count * scratch + index, registered_PD_root_cells=count * 17,
        PD_constructed_claimed=False, Class_defined=False)


def qualify(catalogue, source, methods, fields, *, type_record, type_row, jcls_source,
        mhrm_source, method_range, normal_range, normal_rows, names, payloads,
        method_facts, canonical_name, state, layout, runtime, direct_dependencies,
        alias_owner, initial_bound, origin):
    """Preserve complete declarations/layouts; do not grant Code admission."""
    cid = catalogue['id']
    j = list(map(int, jcls_source.splitlines()[1].strip()[6:].split(',')))
    need(origin['profile'] == PROFILE and origin['class_id'] == cid
        and origin['name'] == canonical_name == source.name == catalogue['name']
        and origin['original_Class_SHA256'] == catalogue['origin']['sha256']
        and origin['source_id'] == catalogue['origin']['source_id']
        and catalogue['origin']['loader'] == 'platform' and origin['loader'] == 1
        and not catalogue['origin'].get('generated') and not catalogue['origin'].get('transformed')
        and source.access == catalogue['access'] and not source.access & 0xa200
        and source.parent and type_record['kind'] == 1,
        'Separately qualified original ordinary platform JRT class required')
    need(j[2:7] == [1, origin['module'], 0, source.access, 65]
        and alias_owner == cid and initial_bound == 0,
        'Actual nonhidden named module/self PD alias with initially unbound root required')
    result = metadata(catalogue, methods, type_record, type_row, jcls_source, mhrm_source,
        method_range, normal_range, normal_rows, names, payloads, method_facts, structural=True)
    need(len(methods) == len(source.methods) == len(catalogue['method_ids'])
        and [method['method_id'] for method in methods] == catalogue['method_ids'],
        'Complete original constructor, initializer and normal method inventory required')
    need([{key: field[key] for key in ('name', 'descriptor', 'access', 'constant_value')}
        for field in fields] == source.fields, 'Whole exact original field inventory required')
    need(state['source_sha256'] == catalogue['origin']['sha256'] and state['name'] == source.name
        and state['access'] == source.access, 'Original class-state identity required')
    statics = [field for field in fields if field['access'] & 8]
    need(len(state['fields']) == len(statics) and all(
        (a['name'], a['descriptor'], a['access'], a['constant']) ==
        (b['name'], b['descriptor'], b['access'], b['constant_value'])
        for a, b in zip(state['fields'], statics)), 'Whole static-field/ConstantValue inventory required')
    initializers = [method for method in methods if method['name'] == '<clinit>']
    need(len(initializers) <= 1 and bool(initializers) == (state['initializer'] is not None),
        'Whole original initializer inventory required')
    if initializers:
        init, = initializers
        need(state['initializer']['method'] == init['method_id']
            and state['initializer']['code_sha256'] == init['compiler']['code_sha256'],
            'Original initializer UID and Code digest required')
    need(layout['class_id'] == cid and layout['source_sha256'] == catalogue['origin']['sha256']
        and layout['name'] == source.name and layout['defining_loader'] == 'platform'
        and layout['candidate'] is not None and runtime['type_id'] == cid and runtime['kind'] == 0
        and runtime['payload_bytes'] == layout['candidate']['payload_bytes']
        and runtime['reference_prefix'] == layout['candidate']['reference_prefix'],
        'Complete original instance layout and actual RTYP dimensions required')
    own = [row['member'] for row in layout['candidate']['fields'] if row['member']['owner'] == cid]
    instance = [(index, field) for index, field in enumerate(fields) if not field['access'] & 8]
    need(len(own) == len(instance) and all(
        (a['owner'], a['index'], a['name'], a['descriptor'], a['access']) ==
        (cid, index, b['name'], b['descriptor'], b['access'])
        for a, (index, b) in zip(own, instance)), 'Every own original instance field must match its layout')
    need(direct_dependencies and direct_dependencies[0] == type_record['parent_component']
        and len(direct_dependencies) == 1 + len(source.interfaces)
        and len(set(direct_dependencies)) == len(direct_dependencies) and cid not in direct_dependencies,
        'Exact original superclass and direct interfaces required')
    result.update(definition_policy=1, source_profile=PROFILE, loader=1, module=origin['module'],
        original_origin=copy.deepcopy(catalogue['origin']), runtime_module_origin=copy.deepcopy(origin),
        original_fields=fields, original_class_state=state, original_packed_layout=layout,
        original_RTYP=runtime, dependencies=list(direct_dependencies),
        current_PD=dict(alias_owner=cid, initial_bound=0, initial_root=0,
            required_nonnull_factory_root=origin['PD_root_index'], PD_state_modified=False),
        loaded_state_seeded=False, Class_defined=False, method_execution_admitted=False,
        class_initialization_requested=False, ConstantValue_initialized_claimed=False,
        instance_allocation_admitted=False, metadata_Source_inverse=METADATA_INVERSE)
    return result


def definition_row(record, *, matcher_index, dependency_first):
    origin = record['runtime_module_origin']
    cid = record['class_id']
    need(record['source_profile'] == PROFILE and record['definition_policy'] == 1
        and record['loader'] == 1 and 0 < record['module'] < 128
        and origin['profile'] == PROFILE and origin['class_id'] == cid
        and origin['name'] == record['name'] and origin['module'] == record['module']
        and origin['loader'] == record['loader']
        and origin['original_Class_SHA256'] == record['original_Class_SHA256']
        and record['TypeRow16'][1:] == [1, 1, 0]
        and record['current_PD'] == dict(alias_owner=cid, initial_bound=0, initial_root=0,
            required_nonnull_factory_root=origin['PD_root_index'], PD_state_modified=False)
        and not record['loaded_state_seeded'] and not record['method_execution_admitted'],
        'Separately qualified runtime-module structure required')
    m = list(map(int, record['MHRM_ClassRows64_Source'].splitlines()[0].strip()[6:].split(',')))
    return dict(class_id=record['class_id'], name=record['name'], name_id=record['TypeRow16'][0],
        defining_loader=1, module=record['module'], policy=1, parent=record['VM_Classfile_parent'],
        dependency_first=dependency_first, dependency_count=len(record['dependencies']),
        dependencies=list(record['dependencies']), matcher_index=matcher_index,
        PD_alias_owner=record['class_id'], runtime_package=m[3],
        original_Class_SHA256=record['original_Class_SHA256'], original_Class_access=record['access'],
        original_interface=False, definition_state_initialized=False,
        bootstrap_dependency_requires_actual_VM_definition=True,
        runtime_module_profile=PROFILE, method_execution_admitted=False,
        class_initialization_requested=False)


def append_definitions(definition, book, matcher_rows, blob, records, *, epoch, bootstrap_records=()):
    """Append qualified bytes with one fresh epoch, without changing old policy."""
    L = Q.load('named-generated-class-loading-source')
    indices = L.validate_matcher(book, matcher_rows, blob)
    L.validate_definition(definition, book, indices)
    need(type(epoch) is int and 0 < epoch < 2**64 and epoch != book['Source_epoch'] and records,
        'Fresh immutable epoch and nonempty qualified runtime-module cohort required')
    if bootstrap_records:
        model, new_book, rows, byte_blob = Q.append_definitions(definition, book, matcher_rows,
            blob, bootstrap_records, epoch=epoch)
    else:
        model, new_book, rows, byte_blob = copy.deepcopy(definition), copy.deepcopy(book), matcher_rows, blob
        model['Source_epoch'] = new_book['Source_epoch'] = epoch
    entries = copy.deepcopy(new_book['classes'])
    ids = {row['class_id'] for row in entries}
    definitions = {row['class_id']: row for row in model['rows']}
    new_blob = bytearray(byte_blob)
    for record in sorted(records, key=lambda row: row['class_id']):
        cid = record['class_id']
        row = definition_row(record, matcher_index=0, dependency_first=0)
        origin = record['original_origin']
        raw = L.N.A.checked(record['original_Class']).read_bytes()
        source = L.N.I.Source(raw)
        need(cid not in ids and 0 <= cid < book['type_capacity']
            and origin['loader'] == 'platform' and not origin.get('generated') and not origin.get('transformed')
            and hashlib.sha256(raw).hexdigest() == origin['sha256'] == row['original_Class_SHA256']
            and source.name == row['name'] and source.access == row['original_Class_access']
            and origin['source_id'] == record['runtime_module_origin']['source_id']
            and not any(item['loader'] == 1 and item['name'] == source.name for item in entries),
            'New unique original JRT byte/name/access identity required')
        need(all(dep in definitions and definitions[dep]['defining_loader'] == 0
            for dep in row['dependencies']), 'First JRT profile requires independently qualified bootstrap parents')
        Q.dependency_order(model, row['dependencies'])
        new_blob.extend(bytes((-len(new_blob)) % 8))
        offset = len(new_blob)
        new_blob.extend(raw)
        entries.append(dict(class_id=cid, loader=1, name=source.name, source_id=origin['source_id'],
            length=len(raw), FNV64=L.B.fnv64(raw), original_sha256=origin['sha256'], offset=offset))
        ids.add(cid)
    entries.sort(key=L.matcher_key)
    new_indices = {row['class_id']: index for index, row in enumerate(entries)}
    for row in model['rows']:
        row['matcher_index'] = new_indices[row['class_id']]
    for record in sorted(records, key=lambda row: row['class_id']):
        row = definition_row(record, matcher_index=new_indices[record['class_id']],
            dependency_first=len(model['dependencies']))
        model['rows'].append(row)
        model['dependencies'].extend(row['dependencies'])
    need(len(model['dependencies']) <= 1048576, 'Bounded complete definition dependencies required')
    model['rows'].sort(key=lambda row: row['class_id'])
    new_book.update(Source_epoch=epoch, row_count=len(entries), classes=entries)
    new_book.pop('rows', None)
    new_book.pop('blob', None)
    packed = b''.join(struct.pack('<4I3Q', *(row[key] for key in ('class_id', 'loader', 'length')),
        1, row['FNV64'], row['offset'], 0) for row in entries)
    L.validate_matcher(new_book, packed, new_blob)
    L.validate_definition(model, new_book, new_indices)
    need(new_blob[:len(blob)] == blob, 'Every original immutable byte-book byte must be preserved')
    return model, new_book, packed, bytes(new_blob)
