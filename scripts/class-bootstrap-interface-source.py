"""Select original java.base fieldless abstract interfaces; Source only.

No loaded entries, definition state, Java fields or Class mirrors are created.
The separate trusted VM entry must define and strictly commit each dependency.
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
SCHEMA = 'java_base_fieldless_abstract_interface_Source_v1'
STRUCTURAL_SCHEMA = 'java_base_fieldless_interface_structural_Source_v1'
STRICT_PROFILE = 'java_base_fieldless_abstract_interface_v1'
STRUCTURAL_PROFILE = 'java_base_fieldless_interface_structural_v1'
DEFAULT = ROOT / '.boom/class-archive-family-v721-a/source-b/definition-source/verification.json'
ABI = ROOT / 'native-config/class-bootstrap-interface-abi.json'


def need(value, message):
    if not value:
        raise ValueError(message)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def interface_metadata(catalogue, source, methods, type_, type_row, jsource, msource,
                       method_range, normal_range, normal_rows, names, payloads,
                       method_facts, root_cid, canonical_name, *, allow_method_code=False):
    cid = catalogue['id']
    jr, mr = jsource.splitlines(), msource.splitlines()
    j = list(map(int, jr[1].strip()[6:].split(',')))
    m = list(map(int, mr[0].strip()[6:].split(',')))
    nameid, loader, flags, reserved = type_row
    need((loader, flags, reserved) == (0, 1, 0) and nameid != 0xffffffff
         and canonical_name == source.name == catalogue['name'], 'Actual named bootstrap canonical identity')
    need(type_['id'] == cid and type_['kind'] == 2 and type_['name'] == source.name
         and type_['defining_loader'] == 'bootstrap' and type_['source_sha256'] == catalogue['origin']['sha256'],
         'Original TYPE interface/loader/Class hash')
    need(source.parent == 'java/lang/Object' and type_['parent_component'] == m[0] == root_cid
         and j[1] == 0xffffffff and jr[0].strip() == f'QWORD OFFSET boom_t{cid}'
         and jr[2].strip() == 'QWORD 0' and j[2] == m[2] == 0 and j[3] == 0
         and j[5] == m[1] == source.access and not j[4] & 2,
         'Actual JCLS reflective-null parent vs Classfile/TYPE/MHRM VM Object, loader0/module0/access')
    ids = catalogue['method_ids']
    need(not ids or ids == list(range(ids[0], ids[0] + len(ids))), 'Whole original contiguous method UID inventory')
    need(method_range == ([ids[0], len(ids)] if ids else [0, 0]), 'Actual MHRM declaration UID range')
    first, count, status, zero = normal_range
    need(count == len(methods) and status == 1 and zero == 0, 'Actual NMTH complete method range')
    projected = []
    for slot, method in enumerate(methods):
        index = first + slot
        lines = normal_rows[index].splitlines()
        parameters = [value if value is not None else 0xffffffff for value in method['parameter_types']]
        exceptions = [value if value is not None else 0xffffffff for value in method['exception_types']]
        pointer = lambda kind, values: f'OFFSET normal_method_{index}_{kind}' if values else '0'
        unavailable = any(value is None for value in method['parameter_types'] + method['exception_types'] + [method['return_type']])
        need(list(map(int, lines[0].strip()[6:].split(','))) == [cid, slot, method['access'] & 0x1dff, len(parameters)]
             and lines[1].strip() == 'QWORD ' + pointer('params', parameters) + ',' + pointer('exceptions', exceptions)
             and payloads.get((index, 'params'), []) == parameters and payloads.get((index, 'exceptions'), []) == exceptions,
             'Actual NMTH original owner/slot/modifiers and parameter/exception TYPEs')
        backend = lines[15].strip()
        need(list(map(int, lines[2].strip()[6:].split(','))) == [len(exceptions), int(unavailable)]
             and lines[3].strip() == f'QWORD OFFSET normal_method_{index}_name'
             and (backend == 'QWORD 0' or allow_method_code and method['Code_present']
                  and re.fullmatch(r'QWORD OFFSET [A-Za-z_][A-Za-z_0-9]*', backend)),
             'Actual declaration availability/name and preserved backend; no execution admission')
        need(method['Code_present'] or backend == 'QWORD 0', 'Abstract declaration backend remains0')
        length, returns = list(map(int, lines[4].strip()[6:].split(',')))
        need(returns == (method['return_type'] if method['return_type'] is not None else 0xffffffff)
             and length * 2 == len(names[index])
             and names[index].decode('utf-16-le', 'surrogatepass') == method['name'], 'Whole declaration name/return TYPE')
        need(method_facts[method['method_id']] == method['CallerSensitive'], 'Actual trusted JDK annotation/MHRM method facts')
        projected.append(dict(**method, NMTH_record=index, NMTH_row_offset=index * 144,
            NMTH_backend_offset=index * 144 + 136, NMTH_backend=(0 if backend == 'QWORD 0' else backend), NMTH_Source=normal_rows[index],
            NMTH_parameter_payload=parameters, NMTH_exception_payload=exceptions))
    return dict(class_id=cid, name=source.name, name_id=nameid, defining_loader=0, module_id=0,
        runtime_package_id=m[3], source_package=source.name.rpartition('/')[0], access=source.access,
        original_Class_SHA256=catalogue['origin']['sha256'], original_method_ids=ids, methods=projected,
        original_fields=[], original_Classfile_superclass=root_cid, TYPE=type_, TypeRow16=list(type_row),
        JCLS_reflection_parent=0xffffffff, MHRM_VM_parent=root_cid, JCLS_Row48_Source=jsource,
        MHRM_ClassRow64_Source=msource, MHRM_method_range=method_range, NMTH_range=normal_range,
        Code_methods=[dict(method_id=method['method_id'], Code_SHA256=method['compiler']['code_sha256'])
            for method in methods if method['Code_present']], native_methods=[], clinit=None,
        backend_emitted=False, method_execution_admitted=False,
        definition_policy=(3 if any(method['Code_present'] for method in methods) else 2))


def project(args):
    allow_code = getattr(args, 'allow_method_code', False)
    A = module('boot_interface_refs', ROOT / 'scripts/class-shared-archive-source.py')
    X = A.Inputs()
    X.pin('Source_API', __file__)
    X.pin('ABI', ABI)
    F = X.module('finite_table_reader', ROOT / '.boom/class-declaration-admission-v721-a/selector-before/class-archive-family-source.py')
    D = X.module('declaration_reader', ROOT / 'scripts/class-declaration-source.py')
    N = X.module('normal_method_reader', ROOT / 'scripts/normal-methods-source.py')
    P = X.module('original_Class_reader', ROOT / 'scripts/verify-translation-ir.py')
    H = X.module('hierarchy_reader', ROOT / 'scripts/verify-batch-metadata.py')
    FR = X.module('annotation_reader', ROOT / 'scripts/verify-batch-frames.py')
    definition = X.read('definition_Source', args.definition_source)
    model = X.read('definition_model', definition['outputs']['model'])
    protocol = X.read('original_protocol', definition['inputs']['original_defineClass1_protocol'])
    targets = X.read('target_joins', definition['inputs']['target_joins'])
    summary = X.read('original_summary', definition['inputs']['original_Source_summary'])
    namespace = X.read('namespace', definition['inputs']['namespace'])
    qualification = X.read('Object_bootstrap_qualification', definition['inputs']['bootstrap_Source_qualification'])
    root_cid = model['bootstrap_root_ClassID']
    need(qualification['verified'] and qualification['Source_only'] and qualification['class_id'] == root_cid
         and qualification['Source_epoch'] == model['Source_epoch'] and qualification['actual_parent'] == definition['actual_parent']
         and qualification['coverage'] == [0, 0, 0] and not qualification['loaded_state_seeded'], 'Existing qualified Object VM entry cohort')
    java_base = qualification['actual_java_base_module']
    need((java_base['module_index'], java_base['loader'], java_base['name'], java_base['canonical_module_root']) ==
         (0, 0, 'java.base', 'boom_java_class_module_roots+0'), 'Actual java.base binding Source')
    for key in ('original_module_info', 'module_provider_Source', 'module_provider_COFF', 'original_runtime_Source'):
        X.pin('java_base/' + key, java_base[key])
    mi = P.Source(Path(java_base['original_module_info']['path']).read_bytes())
    packages = set()
    for name, data in mi.attrs:
        if name == 'ModulePackages':
            reader = P.Reader(data)
            for _ in range(reader.u2()):
                tag, value = mi.cp[reader.u2()]
                need(tag == 20, 'Original ModulePackages CP kind')
                packages.add(mi.text(value))
            need(reader.position == len(data), 'Whole original module package inventory')
    need(packages, 'Original java.base ModulePackages')
    parent = X.read('actual_parent', definition['actual_parent'])
    composition = X.read('composition', parent['composition'])
    metadata = X.read('metadata', parent['metadata_candidate'])
    objects = {str(Path(ref['path']).resolve()).casefold(): ref for ref in composition['actual_linked_objects']}
    with X.pin('catalogue', protocol['original_Source_Class_plan']).open(encoding='utf8') as stream:
        classes = {row['id']: row for row in map(json.loads, stream)}
    lookup, _, _, _ = H.source_model(list(classes.values()))
    system_path = X.pin('original_system_catalogue', summary['frames']['original_system_catalog'])
    system = json.loads(system_path.read_bytes())
    image = system_path.parent / 'image'
    raw, candidates, exclusions = {}, {}, []
    for cid, catalogue in classes.items():
        origin = catalogue['origin']
        if origin['source_id'] != 'jdk:java.base' or origin['loader'] != 'bootstrap' or catalogue['access'] & 0x600 != 0x600:
            continue
        path = (image / origin['jar_entry']).resolve()
        need(path.is_relative_to(image.resolve()), 'Original JDK image Class path')
        data = path.read_bytes()
        need(system['classes'][origin['binary_name']] == origin and hashlib.sha256(data).hexdigest() == origin['sha256'],
             'Original locked JDK catalogue/Class bytes')
        source = P.Source(data)
        reason = ('Original interface has fields' if source.fields else
            'Original interface has constructor or class initializer' if any(method['name'] in ('<init>', '<clinit>') for method in source.methods) else
            'Original interface has native or invalid absent-Code declaration' if allow_code and any(method['access'] & 0x100
                or (source.code(method) is None and (not method['access'] & 0x400 or method['access'] & 8)) for method in source.methods) else
            'Original interface has Code/native/nonabstract declaration' if not allow_code and any(source.code(method) is not None
                or method['access'] & 0x108 or not method['access'] & 0x400 for method in source.methods) else None)
        if reason:
            exclusions.append(dict(class_id=cid, name=catalogue['name'], reason=reason))
        else:
            candidates[cid], raw[cid] = catalogue, data
            X.pin('original_Class/' + str(cid), path)
    wanted = set(candidates)
    compiler = {}
    for shard in summary['shards']:
        selected = [cid for cid in wanted if cid // 256 == shard['id']]
        if selected:
            with zipfile.ZipFile(X.pin('compiler_shard/' + str(shard['id']), shard['zip'])) as z:
                for cid in selected:
                    compiler[cid] = json.loads(z.read(f'classes/{cid:06}.json'))
    type_rows = X.pin('TypeRows', definition['inputs']['registry_table/type_rows']).read_bytes()
    name_rows = X.pin('NameRows', definition['inputs']['registry_table/name_rows']).read_bytes()
    name_units = X.pin('NameUTF16', definition['inputs']['registry_table/name_units']).read_bytes()
    DF = X.module('definition_reader', definition['inputs']['Source_API'])
    with zipfile.ZipFile(X.pin('TYPE_index', targets['original_TYPE_index'])) as z:
        types = {row['id']: row for row in map(json.loads, z.open('types.jsonl')) if row['id'] in wanted}
    with zipfile.ZipFile(X.pin('descriptor_TYPE_index', summary['runtime_metadata']['index'])) as z:
        type_names = {(row['defining_loader'], row['name']): row['id'] for row in map(json.loads, z.open('types.jsonl'))}
    def resolve(text):
        rank, base = len(text) - len(text.lstrip('[')), text.lstrip('[')
        if base.startswith('L') and base.endswith(';'):
            cid = lookup('bootstrap', base[1:-1])
            loader = classes[cid]['origin']['loader'] if cid is not None else None
            name = text if rank else base[1:-1]
        else:
            need(base in 'ZBCSIJFDV' and (not rank or base != 'V'), 'Original declaration descriptor')
            loader, name = 'bootstrap', text if rank else base
        return type_names.get((loader, name))
    jtext = X.pin('actual_JCLS_Source', targets['actual_JCLS_assembly']).read_text()
    mtext = X.pin('actual_MHRM_Source', targets['actual_MHRM_assembly']).read_text()
    jrows = F.table_rows(jtext, 'boom_java_class_records LABEL BYTE', 3, wanted)
    mrows = F.table_rows(mtext, 'mhmm_classes LABEL BYTE', 4, wanted)
    ranges = F.table_rows(mtext, 'mhmm_class_method_ranges LABEL DWORD', 1, wanted)
    holders = F.dwords(mtext, 'mhmm_interface_holders LABEL DWORD', 'mhmm_class_method_ranges LABEL DWORD')
    facts = [int(value) for line in mtext.split('mhmm_method_facts LABEL BYTE\n', 1)[1].split('mhmm_namespace_types LABEL DWORD\n', 1)[0].splitlines()
        if line.startswith(' BYTE ') for value in line.strip()[5:].split(',')]
    del jtext, mtext
    for key in ('actual_JCLS_object', 'actual_MHRM_object'):
        ref = targets[key]
        need(objects.get(str(Path(ref['path']).resolve()).casefold()) == ref, 'Actual metadata owner retained')
        X.pin(key, ref)
    module_owner = java_base['module_provider_COFF']
    need(objects.get(str(Path(module_owner['path']).resolve()).casefold()) == module_owner,
         'Actual java.base module provider owner retained in the parent graph')
    # Verify the finite current TYPE40 definitions and complete ancestor arrays;
    # the original index alone is not evidence of a currently linked descriptor.
    remaining, actual_types = set(wanted), {}
    for unit in summary['runtime_metadata']['units']:
        if not remaining:
            break
        path = Path(unit['assembly']['path'])
        text = path.read_text()
        matches = {int(match[1]): match for match in re.finditer(
            r'^boom_t(\d+) DWORD[^\n]*\n[^\n]*\n[^\n]*\n', text, re.M) if int(match[1]) in remaining}
        if not matches:
            continue
        owner = objects.get(str(path.with_suffix('.obj').resolve()).casefold())
        need(owner is not None, 'Actual TYPE descriptor owner retained in the parent graph')
        X.pin('actual_TYPE_Source/' + path.name, unit['assembly'])
        X.pin('actual_TYPE_COFF/' + path.name, owner)
        for cid, match in matches.items():
            type_ = types[cid]
            ancestors = type_['ancestors']
            parent_symbol = '0' if type_['parent_component'] is None else 'OFFSET boom_t' + str(type_['parent_component'])
            expected = (f'boom_t{cid} DWORD 054595045h,1,{type_["kind"]},{type_["marker_flags"]}\n'
                f' QWORD {parent_symbol},' + (f'OFFSET boom_ancestors{cid}' if ancestors else '0') +
                f'\n DWORD {len(ancestors)},0\n')
            if ancestors:
                expected += f'boom_ancestors{cid} LABEL QWORD\n' + ''.join(f' QWORD OFFSET boom_t{value}\n' for value in ancestors)
            need(text[match.start():match.start() + len(expected)] == expected, 'Complete current TYPE40 and ancestor Source identity')
            actual_types[cid] = dict(Source=X.refs['actual_TYPE_Source/' + path.name], COFF=owner, complete_Source=expected)
        remaining -= set(matches)
    need(not remaining, 'Every finite bootstrap interface has a current actual TYPE descriptor')
    normal, = [unit for unit in metadata['units'] if unit['role'] == 'normal-Methods-capacity']
    need(objects.get(str(Path(normal['object']['path']).resolve()).casefold()) == normal['object'], 'Actual NMTH owner retained')
    X.pin('actual_NMTH_object', normal['object'])
    nranges, nrows, names, payloads = D.normal_rows(X.pin('actual_NMTH_Source', normal['assembly']), wanted)
    access = X.pin('actual_Access_Source', protocol['Json_factory']['actual_access_Source']).read_text()
    aliases = F.dwords(access, 'provider_access_domain_aliases LABEL DWORD', '.code')
    bound = F.dwords(access, 'boom_provider_access_domain_bound LABEL DWORD', '.data?')
    need(f'boom_provider_access_domain_roots QWORD {namespace["type_capacity"]} DUP(?)' in access,
         'Actual PD root BSS bank begins empty')
    del access
    factory = X.read('nonnull_PD_factory_model', protocol['Json_factory']['PD_factory_model'])
    nonnull = {row['class_id'] for row in factory['bindings']}
    registry = X.read('registry_Source', definition['inputs']['registry_data'])
    registry_text = X.pin('registry_assembly', registry['assembly']).read_text()
    need(registry['all_entries_initial_zero'] and registry['coverage'] == [0, 0, 0]
         and registry['Source_epoch'] == model['Source_epoch']
         and f'boom_class_loading_entries DWORD {model["name_capacity"] * model["loader_count"]} DUP(?)' in registry_text
         and 'boom_class_loading_control QWORD 4 DUP(?)' in registry_text,
         'Original Core BSS is initially zero, never a claim about current live entries')
    records = {}
    for cid in sorted(wanted):
        try:
            catalogue, data = candidates[cid], raw[cid]
            source, methods, fields = D.declaration_inventory(catalogue, data, compiler[cid], P, structural=allow_code)
            need(not fields and not source.fields and source.name.rpartition('/')[0] in packages,
                 'Fieldless original java.base package member')
            need(source.access & 0x600 == 0x600 and all(not method['native'] and method['name'] not in ('<init>', '<clinit>')
                 and (method['Code_present'] and allow_code or method['access'] & 0x400 and not method['access'] & 8)
                 for method in methods), 'Every original interface method is either qualified abstract or retained structural Code')
            _, _, originals = N.original_methods(data)
            _, annotation_methods = FR.original_methods(data)
            for method, original, annotated in zip(methods, originals, annotation_methods):
                params, returns = N.descriptor_types(method['descriptor'])
                need((original['name'], original['descriptor'], original['slot']) == (method['name'], method['descriptor'], method['slot'])
                     and (annotated['name'], annotated['descriptor'], annotated['access']) == (method['name'], method['descriptor'], method['access']),
                     'Original reflection/annotation declaration inventory')
                method.update(parameter_descriptors=params, parameter_types=list(map(resolve, params)),
                    return_descriptor=returns, return_type=resolve(returns), exception_names=original['exceptions'],
                    exception_types=[resolve('L' + name + ';') for name in original['exceptions']],
                    CallerSensitive=int('Ljdk/internal/reflect/CallerSensitive;' in annotated['annotations']),
                    original_reflection_attributes=original)
            need(cid in types, 'Actual TYPE interface is provided')
            record = interface_metadata(catalogue, source, methods, types[cid], struct.unpack_from('<4I', type_rows, cid * 16),
                jrows[cid], mrows[cid], list(map(int, ranges[cid].strip()[6:].split(','))), nranges[cid], nrows, names, payloads,
                facts, root_cid, DF.canonical_name(struct.unpack_from('<I', type_rows, cid * 16)[0], name_rows, name_units),
                allow_method_code=allow_code)
            m = list(map(int, mrows[cid].splitlines()[0].strip()[6:].split(',')))
            direct = [lookup('bootstrap', name) for name in source.interfaces]
            need(None not in direct and all(value in holders[m[6]:m[6]+m[7]] for value in direct), 'Actual direct superinterface holders')
            need(aliases[cid] == cid and bound[cid] == 1 and cid not in nonnull,
                 'Original self-alias/bound PD cell, no nonnull factory writer')
            record.update(original_origin=catalogue['origin'], actual_TYPE=actual_types[cid], direct_superinterfaces=direct,
                dependencies=[root_cid] + direct, dependency_kinds=['Classfile_VM_Object_superclass'] + ['direct_superinterface'] * len(direct),
                current_PD=dict(alias_owner=cid, initial_bound=1, initial_root=0, in_nonnull_factory_bindings=False,
                    actual_CLPD_result_if_unchanged='healthy native NULL', PD_state_modified=False),
                canonical_root_symbol=f'boom_java_class_roots+{cid * 8}',
                compiler_shard=X.refs['compiler_shard/' + str(cid // 256)], actual_Core_empty_is_runtime_precondition=True,
                loaded_state_seeded=False, definition_executed=False,
                source_policy=(STRUCTURAL_PROFILE if record['definition_policy'] == 3 else STRICT_PROFILE))
            records[cid] = record
        except ValueError as error:
            exclusions.append(dict(class_id=cid, name=candidates[cid]['name'], reason=str(error)))
    # A qualifier cannot lend an unprovided parent to its dependent interface.
    while True:
        rejected = {cid: next((dep for dep in row['dependencies'] if dep != root_cid and dep not in records), None)
            for cid, row in records.items()}
        rejected = {cid: dep for cid, dep in rejected.items() if dep is not None}
        if not rejected:
            break
        for cid, dep in rejected.items():
            exclusions.append(dict(class_id=cid, name=records[cid]['name'], reason=f'Unprovided bootstrap interface dependency {dep}'))
            del records[cid]
    return A, X, model, java_base, records, exclusions, raw, qualification


def prepare(args):
    allow_code = getattr(args, 'allow_method_code', False)
    schema, profile = (STRUCTURAL_SCHEMA, STRUCTURAL_PROFILE) if allow_code else (SCHEMA, STRICT_PROFILE)
    A, X, model, java_base, records, exclusions, raw, qualification = project(args)
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored bootstrap Source output')
    (output / 'classes').mkdir(parents=True)
    for cid, record in records.items():
        record['original_Class'] = A.save(output / 'classes' / f'{cid}.class', raw[cid])
    selection = A.save(output / 'selection.json', dict(schema=schema, Source_epoch=model['Source_epoch'],
        namespace=X.refs['namespace'], profile=profile, bootstrap_Object=model['bootstrap_root_ClassID'],
        java_base_module=java_base, rows=list(records.values()), exclusions=exclusions))
    X.unchanged()
    return A.save(output / 'verification.json', dict(schema=schema, profile=profile, allow_method_code=allow_code,
        verified=True, Source_only=True,
        Source_epoch=model['Source_epoch'], namespace=X.refs['namespace'], actual_parent=qualification['actual_parent'],
        type_capacity=model['type_capacity'], name_capacity=model['name_capacity'], loader_count=model['loader_count'],
        selected_ClassIDs=sorted(records), row_count=len(records),
        abstract_declarations=sum(bool(method['access'] & 0x400) for row in records.values() for method in row['methods']),
        Code_methods=sum(len(row['Code_methods']) for row in records.values()), method_execution_admitted=False,
        definition_policy_counts={str(policy):sum(row['definition_policy'] == policy for row in records.values()) for policy in (2, 3)},
        outputs=dict(selection=selection), inputs=X.refs, inputs_before_after_equal=True,
        Core_initial_zero_Source_verified=True, current_live_Core_entries_claimed_empty=False,
        runtime_requires_actual_Object_and_superinterfaces_committed=True, runtime_requires_actual_java_base_Module_root=True,
        runtime_requires_actual_healthy_null_PD=True, runtime_requires_strict_reserve_mirror_commit=True,
        new_Java_IDs=0, new_oop_roots=0, loaded_state_seeded=False, definition_executed=False,
        coverage=[0, 0, 0], ML_LINK_Native_JVM_GPU_Git_executed=False, full_game_ready=False))


def validate(path, *, namespace, epoch, actual_parent):
    """Reproject real inputs once; embedded records cannot authorize themselves."""
    A = module('bootstrap_interface_validation_refs', ROOT / 'scripts/class-shared-archive-source.py')
    V = A.Inputs()
    proof = V.read('bootstrap_interface_Source', path)
    need(proof['schema'] in (SCHEMA, STRUCTURAL_SCHEMA), 'Recognized strict or structural bootstrap Source schema')
    allow_code = proof['schema'] == STRUCTURAL_SCHEMA
    profile = STRUCTURAL_PROFILE if allow_code else STRICT_PROFILE
    need(proof.get('allow_method_code', False) == allow_code and proof.get('profile', profile) == profile
         and proof['verified'] and proof['Source_only']
         and proof['namespace'] == namespace and proof['Source_epoch'] == epoch
         and proof['actual_parent'] == actual_parent and proof['coverage'] == [0, 0, 0]
         and proof['new_Java_IDs'] == proof['new_oop_roots'] == 0
         and not proof['loaded_state_seeded'] and not proof['definition_executed']
         and not proof['current_live_Core_entries_claimed_empty']
         and not proof['ML_LINK_Native_JVM_GPU_Git_executed'],
         'Exact bootstrap interface Source profile, namespace, epoch and parent')
    selection = V.read('bootstrap_interface_selection', proof['outputs']['selection'])
    _, X, model, java_base, expected, exclusions, raw, qualification = project(argparse.Namespace(
        definition_source=Path(proof['inputs']['definition_Source']['path']), allow_method_code=allow_code))
    need(X.refs == proof['inputs'] and selection['schema'] == proof['schema']
         and selection['Source_epoch'] == epoch and selection['namespace'] == namespace
         and selection['profile'] == profile
         and selection['bootstrap_Object'] == model['bootstrap_root_ClassID']
         and selection['java_base_module'] == java_base and selection['exclusions'] == exclusions,
         'Actual original Class/compiler/TYPE/JCLS/MHRM/NMTH/PD input projection')
    records = {}
    for value in selection['rows']:
        record = dict(value)
        ref = record.pop('original_Class')
        cid = record['class_id']
        need(cid not in records and cid in expected and record == expected[cid],
             'Every bootstrap row equals the complete actual Source projection')
        need(V.pin('original_Class/' + str(cid), ref).read_bytes() == raw[cid],
             'Output original Classfile bytes equal the locked JDK source')
        records[cid] = value
    need(sorted(records) == sorted(expected) == proof['selected_ClassIDs'] and proof['row_count'] == len(records)
         and proof['abstract_declarations'] == sum(bool(method['access'] & 0x400) for row in expected.values() for method in row['methods'])
         and not proof.get('method_execution_admitted', False)
         and proof.get('Code_methods', 0) == sum(len(row['Code_methods']) for row in expected.values())
         and proof.get('definition_policy_counts') == {str(policy):sum(row['definition_policy'] == policy for row in expected.values()) for policy in (2, 3)}
         and proof['type_capacity'] == model['type_capacity'] and proof['name_capacity'] == model['name_capacity']
         and proof['loader_count'] == model['loader_count'], 'Whole finite bootstrap selection and capacities')
    X.unchanged()
    V.unchanged()
    return proof, records


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--definition-source', type=Path, default=DEFAULT)
    parser.add_argument('--allow-method-code', action='store_true', help='Select a structural definition profile; never admits method execution')
    parser.add_argument('--output', type=Path, required=True)
    print(json.dumps(prepare(parser.parse_args())), flush=True)
