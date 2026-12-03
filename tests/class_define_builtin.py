"""Prepare the real original-Java builtin defineClass1 integration fixture.

The default is Source-only: it checks original Class bytes and method roles,
then freezes a finite current-389 fixture plan. It never loads a DLL or writes
Java fields, Class initialization state, mirrors, PD roots or loaded entries.
The plan deliberately requires a newly proved current VM lifecycle and a real
bootstrap Object definition before a nonnull-loader positive can be executed.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MATCHER = ROOT / '.boom/class-bytes-match-v714-a/source-b/verification.json'
CURRENT = ROOT / '.boom/plugin-cache-lambda-integration-v711-a/image-a'
G229 = ROOT / '.boom/class-for-name-builtin-component-v307-a'
LIFECYCLE = ROOT / '.boom/inflater-component-v282-a/lifecycle-prototype-c'
PD_MODEL = ROOT / '.boom/normal-protection-domains-factories-v537-a/source-c/source-model.json'
PARSER = ROOT / 'scripts/verify-translation-ir.py'
SOURCE_API = ROOT / 'scripts/class-define-builtin-source.py'
ABI = ROOT / 'native-config/class-define-builtin-abi.json'
STATE_ABI = ROOT / 'native-config/class-definition-state-abi.json'
TARGET = 'org/apache/logging/log4j/core/config/builder/api/ConfigurationBuilderFactory'
DESCRIPTOR = '(Ljava/lang/ClassLoader;Ljava/lang/String;[BIILjava/security/ProtectionDomain;Ljava/lang/String;)Ljava/lang/Class;'

# These are names/descriptors, not server offsets or a hand-built Java layout.
ROLES = {
    'native1': ('java/lang/ClassLoader', 'defineClass1', DESCRIPTOR),
    'loaded_native': ('java/lang/ClassLoader', 'findLoadedClass0', '(Ljava/lang/String;)Ljava/lang/Class;'),
    'loaded_wrapper': ('java/lang/ClassLoader', 'findLoadedClass', '(Ljava/lang/String;)Ljava/lang/Class;'),
    'add_class': ('java/lang/ClassLoader', 'addClass', '(Ljava/lang/Class;)V'),
    'define_wrapper': ('java/lang/ClassLoader', 'defineClass', '(Ljava/lang/String;[BIILjava/security/ProtectionDomain;)Ljava/lang/Class;'),
    'pre_define': ('java/lang/ClassLoader', 'preDefineClass', '(Ljava/lang/String;Ljava/security/ProtectionDomain;)Ljava/security/ProtectionDomain;'),
    'post_define': ('java/lang/ClassLoader', 'postDefineClass', '(Ljava/lang/Class;Ljava/security/ProtectionDomain;)V'),
    'source_location': ('java/lang/ClassLoader', 'defineClassSourceLocation', '(Ljava/security/ProtectionDomain;)Ljava/lang/String;'),
    'system_loader': ('java/lang/ClassLoader', 'getSystemClassLoader', '()Ljava/lang/ClassLoader;'),
    'platform_loader': ('java/lang/ClassLoader', 'getPlatformClassLoader', '()Ljava/lang/ClassLoader;'),
    'parent_loader': ('java/lang/ClassLoader', 'getParent', '()Ljava/lang/ClassLoader;'),
    'unnamed_module': ('java/lang/ClassLoader', 'getUnnamedModule', '()Ljava/lang/Module;'),
    'class_loader_ctor': ('java/lang/ClassLoader', '<init>', '(Ljava/lang/Void;Ljava/lang/String;Ljava/lang/ClassLoader;)V'),
    'class_loader_named_ctor': ('java/lang/ClassLoader', '<init>', '(Ljava/lang/String;Ljava/lang/ClassLoader;)V'),
    'secure_loader_ctor': ('java/security/SecureClassLoader', '<init>', '(Ljava/lang/String;Ljava/lang/ClassLoader;)V'),
    'builtin_loader_ctor': ('jdk/internal/loader/BuiltinClassLoader', '<init>', '(Ljava/lang/String;Ljdk/internal/loader/BuiltinClassLoader;Ljdk/internal/loader/URLClassPath;)V'),
    'app_loader_ctor': ('jdk/internal/loader/ClassLoaders$AppClassLoader', '<init>', '(Ljdk/internal/loader/BuiltinClassLoader;Ljdk/internal/loader/URLClassPath;)V'),
    'platform_loader_ctor': ('jdk/internal/loader/ClassLoaders$PlatformClassLoader', '<init>', '(Ljdk/internal/loader/ClassLoaders$BootClassLoader;)V'),
    'uri_ctor': ('java/net/URI', '<init>', '(Ljava/lang/String;)V'),
    'uri_to_url': ('java/net/URI', 'toURL', '()Ljava/net/URL;'),
    'code_source_ctor': ('java/security/CodeSource', '<init>', '(Ljava/net/URL;[Ljava/security/CodeSigner;)V'),
    'get_pd': ('java/security/SecureClassLoader', 'getProtectionDomain', '(Ljava/security/CodeSource;)Ljava/security/ProtectionDomain;'),
    'pd_loader': ('java/security/ProtectionDomain', 'getClassLoader', '()Ljava/lang/ClassLoader;'),
    'pd_source': ('java/security/ProtectionDomain', 'getCodeSource', '()Ljava/security/CodeSource;'),
    'class_name': ('java/lang/Class', 'getName', '()Ljava/lang/String;'),
    'class_loader': ('java/lang/Class', 'getClassLoader', '()Ljava/lang/ClassLoader;'),
    'class_module': ('java/lang/Class', 'getModule', '()Ljava/lang/Module;'),
    'module_name': ('java/lang/Module', 'getName', '()Ljava/lang/String;'),
    'list_add': ('java/util/ArrayList', 'add', '(Ljava/lang/Object;)Z'),
    'list_size': ('java/util/ArrayList', 'size', '()I'),
    'list_get': ('java/util/ArrayList', 'get', '(I)Ljava/lang/Object;'),
    'object_ctor': ('java/lang/Object', '<init>', '()V'),
}


def require(value, message):
    if not value:
        raise AssertionError(message)


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def checked(ref):
    require(artifact(ref['path']) == ref, 'Changed input: ' + ref['path'])
    return Path(ref['path'])


def read(ref):
    return json.loads(checked(ref).read_bytes())


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def unique_refs(refs):
    result = {}
    for ref in refs:
        key = os.path.normcase(str(Path(ref['path']).resolve()))
        require(key not in result or result[key] == ref, 'Conflicting input identity')
        result[key] = ref
    return list(result.values())


def save(path, value):
    raw = value if isinstance(value, bytes) else (value.encode('utf-8') if isinstance(value, str)
        else (json.dumps(value, indent=2) + '\n').encode('utf-8'))
    with Path(path).open('xb') as stream:
        stream.write(raw)
    return artifact(path)


def original_facts(matcher_ref):
    """One bounded catalogue pass, small original Classes, no graph rebuild."""
    proof = read(matcher_ref)
    require(proof['verified'] is True and proof['Source_only'] is True
        and proof['inputs_before_after_equal'] is True
        and proof['definition_or_loading_executed'] is False, 'Frozen recognition Source proof')
    book = read(proof['book'])
    require(book['coverage'] == [0, 0, 0] and not book['original_classes_defined']
        and book['Source_Class_byte_recognition_only'] is True, 'No Source-defined classes')
    provenance_ref = next(ref for ref in proof['inputs'] if Path(ref['path']).name == 'Source-provenance.json')
    provenance = read(provenance_ref)
    require(book['Source_epoch'] == provenance['Source_epoch']
        and book['type_capacity'] == provenance['JCLS_Row48_count'], 'One current namespace')
    wanted = {role[0] for role in ROLES.values()} | {TARGET, 'jdk/internal/loader/ClassLoaders'}
    catalogue = {}
    with checked(provenance['original_Class_plan']).open(encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            if row['name'] in wanted:
                require(row['name'] not in catalogue, 'Unambiguous original Class name')
                catalogue[row['name']] = row
            if len(catalogue) == len(wanted):
                break
    require(set(catalogue) == wanted, 'Complete finite original-Java role inventory')
    parser = module('define_fixture_original_Class_reader', PARSER)
    raw_by_sha = {ref['digest']['sha256']: ref for ref in proof['inputs']
        if Path(ref['path']).suffix == '.class'}
    g_roles = read(artifact(G229 / 'component-a/roles.json'))
    jdk_root = checked(g_roles['classes']['java/lang/ClassLoader']['source_class']).parents[2]
    classes, methods, inputs = {}, {}, [matcher_ref, proof['book'], provenance_ref,
        provenance['original_Class_plan'], artifact(PARSER), artifact(G229 / 'component-a/roles.json')]
    for name, row in catalogue.items():
        origin = row['origin']
        require(not origin.get('generated'), 'Original Classes only')
        ref = raw_by_sha.get(origin['sha256'])
        if ref is None:
            require(origin['source_id'] == 'jdk:java.base' and origin['loader'] == 'bootstrap',
                'Extra fixture roles must be pinned original java.base Classes')
            ref = artifact(jdk_root / (name + '.class'))
        raw = checked(ref).read_bytes()
        require(ref['digest']['sha256'] == origin['sha256'], 'Original catalogue/Class byte join')
        source = parser.Source(raw)
        require(source.name == name and source.access == row['access']
            and len(source.methods) == len(row['method_ids']), 'Complete original member order')
        inputs.append(ref)
        classes[name] = dict(class_id=row['id'], source=ref, origin=origin,
            access=source.access, parent=source.parent, interfaces=source.interfaces)
        for uid, method in zip(row['method_ids'], source.methods):
            for role, signature in ROLES.items():
                if signature != (name, method['name'], method['descriptor']):
                    continue
                require(role not in methods, 'Unique exact original Java method role')
                code = source.code(method)
                calls, fields, monitor = [], [], []
                for op in parser.stream(code['bytes']) if code else ():
                    if op['opcode'] in (194, 195):
                        monitor.append(dict(pc=op['pc'], opcode=op['opcode']))
                    if op['opcode'] in range(178, 186):
                        operand = op['operand']
                        cp = operand['Interface']['constant'] if 'Interface' in operand else operand['Constant']
                        target = dict(pc=op['pc'], opcode=op['opcode'], cp=cp, **source.member(cp))
                        (fields if op['opcode'] < 182 else calls).append(target)
                methods[role] = dict(class_id=row['id'], method=uid, symbol='boom_m' + str(uid),
                    owner=name, name=method['name'], descriptor=method['descriptor'], access=method['access'],
                    Class_SHA256=origin['sha256'], Code_SHA256=hashlib.sha256(code['bytes']).hexdigest() if code else None,
                    Code_bytes=len(code['bytes']) if code else None, calls=calls, fields=fields, monitors=monitor)
    require(set(methods) == set(ROLES), 'Every fixture role has exact original Code/native declaration')
    require(classes[TARGET]['parent'] == 'java/lang/Object' and not classes[TARGET]['interfaces'],
        'Minimal candidate has exactly one direct Object dependency')
    require(classes['java/lang/Object']['parent'] == '' and not classes['java/lang/Object']['interfaces'],
        'Unique bootstrap Object root has no parent or direct interfaces')
    native = methods['native1']
    require((native['descriptor'], native['access'], native['Code_SHA256']) == (DESCRIPTOR, 0x108, None),
        'Original seven-slot static native defineClass1')
    require(methods['loaded_native']['access'] == 0x112 and methods['loaded_native']['Code_SHA256'] is None,
        'Original receiver/name two-slot findLoadedClass0')
    add = methods['add_class']
    require([(c['owner'], c['name'], c['descriptor']) for c in add['calls']]
        == [('java/util/ArrayList', 'add', '(Ljava/lang/Object;)Z')]
        and all(f['owner'] == 'java/lang/ClassLoader' and f['name'] == 'classes' for f in add['fields'])
        and [m['opcode'] for m in add['monitors']] == [194, 195, 195], 'Real synchronized original addClass retention')
    wrapper = methods['define_wrapper']['calls']
    require([c['name'] for c in wrapper] == ['preDefineClass', 'defineClassSourceLocation', 'defineClass1', 'postDefineClass']
        and [c['pc'] for c in wrapper] == [4, 12, 27, 37], 'Keep original Java definition protocol')
    # The smallest positive target uses the exact existing unsigned domain recipe.
    pd_ref = artifact(PD_MODEL)
    pd = read(pd_ref)
    groups = [group for group in pd['groups'] if classes[TARGET]['class_id'] in group['original_class_ids']]
    require(len(groups) == 1, 'One original target PD group')
    group = groups[0]
    require(group['loader'] == 'vanilla-application' and group['code_source']['signer_ids'] == []
        and group['code_source']['signer_state'] == 'unsigned_archive_no_signature_files', 'Real unsigned original target domain')
    archive = group['code_source']['archive']
    archive_ref = artifact(archive['path'])
    require(all(archive_ref['digest'][k] == archive['digest'][k] for k in ('size', 'sha256')),
        'Exact original target archive')
    with zipfile.ZipFile(checked(archive_ref)) as jar:
        require(hashlib.sha256(jar.read(TARGET + '.class')).hexdigest() == classes[TARGET]['origin']['sha256'],
            'Target Class is an exact original JAR entry')
    for role in ('uri_ctor', 'uri_to_url', 'code_source_ctor', 'get_pd'):
        expected, actual = pd['java_callbacks'][role], methods[role]
        require((expected['method'], expected['class_id'], expected['Code_SHA256'], expected['Class_SHA256'])
            == (actual['method'], actual['class_id'], actual['Code_SHA256'], actual['Class_SHA256']),
            'Existing PD factory uses the exact original Java role: ' + role)
    scratch_cells = pd['domain_count'] * pd['scratch_cells_per_domain']
    require(pd['registered_root_cells'] == scratch_cells + pd['domain_count'],
        'Actual registered PD bank includes scratch roots before return roots')
    pd_source = checked(pd['assembly']).read_text(encoding='utf-8')
    root_declaration = ('boom_normal_protection_domain_roots LABEL QWORD\n'
        + f'npd_scratch_roots QWORD {scratch_cells} DUP(?)\n'
        + f'npd_return_roots QWORD {pd["domain_count"]} DUP(?)\n')
    require(root_declaration in pd_source, 'Source-proved public PD bank order and exact scratch/return extents')
    return_index = scratch_cells + group['domain_index']
    require(scratch_cells <= return_index < pd['registered_root_cells']
        and return_index != group['domain_index'], 'A scratch cell cannot be mistaken for a returned PD root')
    inputs += [pd_ref, pd['assembly'], archive_ref]
    return dict(classes=classes, methods=methods, matcher=proof['book'], Source_epoch=book['Source_epoch'],
        type_capacity=book['type_capacity'], target_PD=dict(domain_index=group['domain_index'],
            loader=2, location=group['code_source']['location'], archive=archive_ref,
            root_symbol='boom_normal_protection_domain_roots', registered_return_root_index=return_index,
            scratch_root_cells=scratch_cells, root_byte_offset=return_index * 8,
            original_unsigned_factory='boom_normal_protection_domain_unsigned_factory',
            use_existing_registered_factory_root=True)), unique_refs(inputs), catalogue


def expect_rejection(action, label):
    try:
        action()
    except (ValueError, AssertionError, KeyError, TypeError):
        return dict(case=label, rejected=True)
    raise AssertionError('Accepted negative Source case: ' + label)


def native_contract_tests(facts, catalogue):
    source = module('define_builtin_fixture_Source_API', SOURCE_API)
    parser = module('define_builtin_fixture_Source_parser', PARSER)
    raw = checked(facts['classes']['java/lang/ClassLoader']['source']).read_bytes()
    def original_methods(blob):
        value = parser.Source(blob)
        return value.name, [dict(name=m['name'], descriptor=m['descriptor'], access=m['access'], code=value.code(m))
            for m in value.methods]
    native = source.project(catalogue['java/lang/ClassLoader'], raw, original_methods)
    require(native['method'] == facts['methods']['native1']['method'], 'Independent original native UID join')
    negatives = []
    for key, changed in [('access', 0x10a), ('argv_slots', 6), ('operation', 1),
                         ('descriptor', '(Ljava/lang/String;)Ljava/lang/Class;'),
                         ('owner', 'java/lang/Object'), ('name', 'defineClass2'),
                         ('code_sha256', '0' * 64)]:
        altered = copy.deepcopy(native)
        altered[key] = changed
        negatives.append(expect_rejection(lambda: source.validate_native(altered), 'altered native ' + key))
    return dict(native=native, independent_declaration_equal=True, negative_cases=negatives)


def integration_cases(facts):
    """Executable expectations; none of these declarations is a passing run."""
    return [
        dict(case='missing_actual_bootstrap_definition', fresh_VM=True, invoke='native1',
            expected=dict(result=0, kind=20, target_entry=0, target_state_phase=0, original_addClass_not_called=True)),
        dict(case='trusted_VM_Object_predefinition', fresh_VM=True, invoke='boom_class_define_bootstrap_root',
            root_CID=facts['classes']['java/lang/Object']['class_id'],
            expected=dict(healthy=True, bootstrap_E1=True, committed_state=True, no_Java_addClass=True,
                exact_original_AOT_Code_TYPE_module_and_registered_root_proved=True)),
        dict(case='original_native1_seven_slots_success', after='trusted_VM_Object_predefinition', invoke='native1',
            argv=['actual_system_loader', 'actual_binary_name_String', 'actual_original_Class_byte_array',
                  0, facts['classes'][TARGET]['source']['digest']['size'], 'actual_registered_target_PD', 'actual_original_source_String'],
            expected=dict(healthy=True, canonical_target_mirror=True, original_addClass_completed=True,
                defining_E1_only=True, committed_state=True, no_target_clinit=True)),
        dict(case='original_findLoaded_native_two_slots', after='original_native1_seven_slots_success', invoke='loaded_native',
            argv=['actual_system_loader', 'actual_binary_name_String'], expected=dict(healthy=True, same_canonical_mirror=True)),
        dict(case='other_loader_not_initiated', after='original_native1_seven_slots_success', invoke='loaded_native',
            argv=['actual_platform_loader', 'actual_binary_name_String'], expected=dict(result=0, kind=20, no_invented_E2=True)),
        dict(case='strict_duplicate_same_original_CID', after='original_native1_seven_slots_success', invoke='native1',
            expected=dict(result=0, kind=20, all_entries_and_state_unchanged=True, no_second_addClass=True,
                proper_Java_LinkageError_materialization_not_yet_claimed=True)),
        dict(case='null_name_uses_matched_original_name', fresh_VM=True, actual_bootstrap_first=True, invoke='native1',
            name=0, expected=dict(healthy=True, canonical_target_mirror=True, defining_E1_only=True)),
        dict(case='null_Class_bytes', fresh_VM=True, invoke='native1', byte_array=0,
            expected=dict(result=0, kind=4, no_publication_or_retention=True)),
        dict(case='invalid_signed_slice', fresh_VM=True, invoke='native1', offset=-1,
            expected=dict(result=0, kind=5, no_publication_or_retention=True)),
        dict(case='changed_original_Class_bytes', fresh_VM=True, invoke='native1', change_real_byte_array_via_runtime_store=True,
            expected=dict(result=0, nonzero_first_error=True, no_publication_or_retention=True)),
        dict(case='wrong_actual_PD_or_null_PD', fresh_VM=True, actual_bootstrap_first=True, invoke='native1',
            expected=dict(result=0, nonzero_first_error=True, target_entry=0, target_state_phase=0,
                existing_Access_PD_roots_aliases_unchanged=True, no_publication_or_retention=True)),
        dict(case='pending_kind_and_high_pending_QWORD', fresh_VM=True, invoke='native1',
            expected=dict(result=0, complete_32B_Context_unchanged=True, no_helper_or_state_or_Java_retention=True)),
    ]


def definition_source_tests(path, facts):
    """Small independent binary/layout replay of the actual four-Class cohort."""
    ref = artifact(path)
    receipt = read(ref)
    require(receipt['schema'] == 'class_define_builtin_Source_v1' and receipt['verified'] is True
        and receipt['Source_only'] is True and receipt['inputs_before_after_equal'] is True
        and receipt['coverage'] == [0, 0, 0] and receipt['all_definition_and_Core_state_initial_zero'] is True
        and receipt['definition_or_loaded_event_executed'] is False, 'Completed zero-state definition Source cohort')
    inputs = [ref] + list(receipt['inputs'].values()) + list(receipt['outputs'].values())
    for value in unique_refs(inputs):
        checked(value)
    model = read(receipt['outputs']['model'])
    require(model['actual_parent'] == artifact(CURRENT / 'build.json')
        and model['Source_epoch'] == facts['Source_epoch'] and model['type_capacity'] == facts['type_capacity']
        and model['StatePool_initial_zero'] is True and model['coverage'] == [0, 0, 0]
        and model['new_Java_IDs'] == model['new_oop_roots'] == 0, 'Current actual cohort and initial-state boundary')
    rows = model['rows']
    require([r['class_id'] for r in rows] == sorted({r['class_id'] for r in rows}),
        'Row64 must be strictly CID-sorted for the native binary search')
    book = read(receipt['inputs']['matcher_book'])
    require(sorted(r['matcher_index'] for r in rows) == list(range(len(book['classes']))),
        'Complete Row64-to-Matcher Row40 bijection')
    packed = bytearray()
    dependencies = []
    for row in rows:
        match = book['classes'][row['matcher_index']]
        require((row['class_id'], row['defining_loader'], row['original_Class_SHA256'])
            == (match['class_id'], match['loader'], match['original_sha256']), 'Exact matched original Class')
        require(row['policy'] == int(row['defining_loader'] != 0)
            and row['definition_state_initialized'] is False, 'Eligibility never seeds a definition')
        first, count = row['dependency_first'], row['dependency_count']
        require(model['dependencies'][first:first+count] == row['dependencies'], 'Exact direct dependency slice')
        values = [row[key] for key in ('class_id','name_id','defining_loader','module','policy','parent',
            'dependency_first','dependency_count','matcher_index','PD_alias_owner','runtime_package')]
        packed.extend(struct.pack('<12I2Q', *values, 0, 0, 0))
        dependencies.extend(row['dependencies'])
    require(bytes(packed) == checked(receipt['outputs']['rows']).read_bytes(), 'Complete independent Row64 packing')
    # Dependency slices preserve their original projection order even though
    # the directory is separately sorted for binary search.
    require(checked(receipt['outputs']['dependencies']).read_bytes()
        == struct.pack('<' + 'I' * len(model['dependencies']), *model['dependencies']), 'Complete dependency DWORD bytes')
    target, = [r for r in rows if r['class_id'] == facts['classes'][TARGET]['class_id']]
    obj, = [r for r in rows if r['class_id'] == facts['classes']['java/lang/Object']['class_id']]
    require(target['dependencies'] == [obj['class_id']] and target['policy'] == 1
        and obj['dependencies'] == [] and obj['policy'] == 0
        and model['bootstrap_root_ClassID'] == obj['class_id'], 'Minimal real Object-to-target definition graph')
    source = module('define_builtin_fixture_frozen_data_API', SOURCE_API)
    expected = source.data_assembly(model, checked(receipt['inputs']['matcher_rows']).read_bytes(),
        checked(receipt['inputs']['matcher_blob']).read_bytes(), add_class_entry=model['original_addClass_entry'])
    require(expected.encode() == checked(receipt['outputs']['data_assembly']).read_bytes(),
        'Whole data Source reproducible from frozen model and original bytes')
    require(model['original_addClass_entry'] == facts['methods']['add_class']['symbol'], 'Exact original Java addClass callback')
    return ref, model, unique_refs(inputs), dict(rows=len(rows), dependencies=len(model['dependencies']),
        Row64_CID_order=[r['class_id'] for r in rows], matcher_indices=[r['matcher_index'] for r in rows],
        complete_Row64_and_dependency_bytes_equal=True, complete_data_Source_equal=True,
        runtime_definition_or_machine_admission=False)


def entry_transform(entry_path):
    original = Path(entry_path).read_bytes()
    text = original.decode('utf-8')
    old = ' call boom_vm_call_game_main'
    new = ' call boom_class_define_fixture'
    require(text.count(old + '\n') == 1 and text.count('boom_process_entry PROC FRAME') == 1,
        'Unique actual current process entry and Main call')
    require('call boom_startup_protection_domains_initialize' in text
        and 'call boom_startup_pd_admit_main' in text and 'VM_ENTRY_REPORT_BYTES EQU 576' in text,
        'Preserve current real System/PD lifecycle and report')
    declaration = 'EXTERN boom_class_define_fixture:PROC\n'
    changed = declaration + text.replace(old + '\n', new + '\n', 1)
    inverse = changed[len(declaration):].replace(new + '\n', old + '\n', 1).encode()
    require(inverse == original, 'Complete entry Source byte inverse')
    return changed, dict(original=artifact(entry_path),
        original_SHA256=hashlib.sha256(original).hexdigest(), changed_SHA256=hashlib.sha256(changed.encode()).hexdigest(),
        exact_changes=[dict(old=old, new=new), dict(inserted_declaration=declaration)],
        complete_Source_byte_inverse=True, all_other_original_PROCs_and_lifecycle_Source_preserved=True,
        original_Main_wrapper_retained_but_not_called=True, Main_report_offsets=[544, 548, 552])


def diagnostics_transform(path, methods):
    raw = Path(path).read_bytes()
    text = raw.decode('utf-8')
    edits = []
    for method in methods:
        symbol = 'boom_m' + str(method)
        for pattern in (r'(?m)^PUBLIC ' + symbol + r'\n',
                        r'(?ms)^' + symbol + r' PROC(?: FRAME)?\n.*?^' + symbol + r' ENDP\n'):
            matches = list(re.finditer(pattern, text))
            require(len(matches) == 1, 'Exactly one old diagnostic declaration/complete PROC: ' + symbol)
            match = matches[0]
            edits.append(dict(start=match.start(), end=match.end(), removed=match[0], symbol=symbol))
        require(not re.search(r'(?m)^' + symbol + r'_native PROC', text), 'Old native helper must not coexist with the new facade')
    changed = text
    for edit in sorted(edits, key=lambda e: e['start'], reverse=True):
        changed = changed[:edit['start']] + changed[edit['end']:]
    inverse = changed
    for edit in sorted(edits, key=lambda e: e['start']):
        inverse = inverse[:edit['start']] + edit['removed'] + inverse[edit['start']:]
    require(inverse.encode('utf-8') == raw, 'Complete two-diagnostic Source byte inverse')
    require(all(not re.search(r'(?m)^boom_m' + str(uid) + r' PROC', changed) for uid in methods),
        'No old diagnostic definition remains')
    return changed, dict(original=artifact(path), removed_methods=methods, edits=edits,
        original_sha256=hashlib.sha256(raw).hexdigest(), changed_sha256=hashlib.sha256(changed.encode()).hexdigest(),
        complete_Source_byte_inverse=True, original_catalogue_rows_and_all_other_Source_preserved=True)


def fixture_assembly(facts, model):
    """ASM-only fixture using the current VM's real original Java entries.

    Native report/scratch holds temporary oops while this explicit-GC runtime
    remains quiescent. This fixture does not invoke GC and grants no GC or
    concurrent mutation admission. Required persistent values already belong
    to the actual JCLS, loader, module and original PD roots.
    """
    roles = facts['methods']
    target, = [r for r in model['rows'] if r['class_id'] == facts['classes'][TARGET]['class_id']]
    obj, = [r for r in model['rows'] if r['class_id'] == facts['classes']['java/lang/Object']['class_id']]
    book = read(facts['matcher'])
    match = book['classes'][target['matcher_index']]
    name = TARGET.replace('/', '.')
    cell = target['defining_loader'] * model['name_capacity'] + target['name_id']
    exports = {'boom_class_define_fixture'}
    procs = {roles[k]['symbol'] for k in ('system_loader','platform_loader','parent_loader','unnamed_module',
        'pd_loader','class_name','class_loader','class_module','module_name','list_size','list_get',
        'define_wrapper','loaded_wrapper','native1')}
    field_map = facts['retention_field_map']
    require(re.fullmatch('boom_field_map[0-9]+', field_map), 'Actual original addClass field-map symbol')
    procs |= {'boom_array_new','boom_array_store','boom_java_property_copy','boom_class_loading_attach',
        'boom_class_define_bootstrap_root',field_map,'CreateFileW','WriteFile','CloseHandle'}
    data = {'boom_heap_ptr','boom_class_loading_pool','boom_class_definition_pool','boom_class_define_builtin_pool',
        'boom_java_platform_properties_pool','boom_class_bytes_match_bytes','boom_normal_protection_domain_roots',
        'boom_java_class_pool','boom_class49839'}
    text = 'OPTION CASEMAP:NONE\n' + ''.join('EXTERN '+s+':PROC\n' for s in sorted(procs))
    text += ''.join('EXTERN '+s+':BYTE\n' for s in sorted(data))
    text += '''.data?
ALIGN 8
PUBLIC boom_class_define_fixture_report
boom_class_define_fixture_report BYTE 1024 DUP(?)
cdtf_written DWORD ?
.const
cdtf_file WORD ''' + ','.join(str(v) for v in 'class-define-fixture.bin'.encode('utf-16-le')[::2]) + ''',0
ALIGN 2
cdtf_name LABEL WORD
''' + ''.join(' WORD '+','.join(str(ord(v)) for v in name[i:i+16])+'\n' for i in range(0,len(name),16)) + '''
.code
; Helper returns a real current-heap byte[]. Only runtime array stores write it.
cdtf_bytes PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 sub rsp,48
 .allocstack 48
 .endprolog
 mov rbx,rcx
 mov rsi,rdx
 mov edi,r8d
 mov rcx,QWORD PTR [boom_heap_ptr]
 mov edx,edi
 mov r8d,8
 mov r9,rbx
 call boom_array_new
 cmp DWORD PTR [rbx],0
 jne cdtf_bytes_zero
 cmp QWORD PTR [rbx+16],0
 jne cdtf_bytes_zero
 test rax,rax
 jz cdtf_bytes_zero
 mov r12,rax
 xor r13d,r13d
cdtf_bytes_loop:
 cmp r13d,edi
 jae cdtf_bytes_ok
 mov rcx,r12
 mov edx,r13d
 movzx r8d,BYTE PTR [rsi+r13]
 mov r9d,8
 mov QWORD PTR [rsp+32],rbx
 call boom_array_store
 cmp DWORD PTR [rbx],0
 jne cdtf_bytes_zero
 cmp QWORD PTR [rbx+16],0
 jne cdtf_bytes_zero
 inc r13d
 jmp cdtf_bytes_loop
cdtf_bytes_ok:
 mov rax,r12
 jmp cdtf_bytes_done
cdtf_bytes_zero:
 xor eax,eax
cdtf_bytes_done:
 add rsp,48
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
cdtf_bytes ENDP

cdtf_write PROC PRIVATE FRAME
 push rbx
 .pushreg rbx
 sub rsp,64
 .allocstack 64
 .endprolog
 lea rcx,cdtf_file
 mov edx,040000000h
 mov r8d,1
 xor r9d,r9d
 mov QWORD PTR [rsp+32],2
 mov QWORD PTR [rsp+40],128
 mov QWORD PTR [rsp+48],0
 call CreateFileW
 cmp rax,-1
 je cdtf_write_bad
 mov rbx,rax
 mov rcx,rbx
 lea rdx,boom_class_define_fixture_report
 mov r8d,1024
 lea r9,cdtf_written
 mov QWORD PTR [rsp+32],0
 call WriteFile
 test eax,eax
 jz cdtf_write_close_bad
 cmp DWORD PTR [cdtf_written],1024
 jne cdtf_write_close_bad
 mov rcx,rbx
 call CloseHandle
 test eax,eax
 setnz al
 movzx eax,al
 jmp cdtf_write_done
cdtf_write_close_bad:
 mov rcx,rbx
 call CloseHandle
cdtf_write_bad:
 xor eax,eax
cdtf_write_done:
 add rsp,64
 pop rbx
 ret
cdtf_write ENDP

PUBLIC boom_class_define_fixture
boom_class_define_fixture PROC FRAME
 push rbx
 .pushreg rbx
 push rsi
 .pushreg rsi
 push rdi
 .pushreg rdi
 push r12
 .pushreg r12
 push r13
 .pushreg r13
 push r14
 .pushreg r14
 push r15
 .pushreg r15
 sub rsp,160
 .allocstack 160
 .endprolog
 mov rbx,rcx
 mov r15,rdx
 lea rsi,boom_class_define_fixture_report
 mov DWORD PTR [rsi],046444243h
 mov DWORD PTR [rsi+4],1
 mov DWORD PTR [rsi+8],1024
 mov DWORD PTR [rsi+24],10
 mov eax,DWORD PTR [r15+544]
 mov DWORD PTR [rsi+484],eax
 mov eax,DWORD PTR [r15+548]
 mov DWORD PTR [rsi+488],eax
 mov eax,DWORD PTR [r15+552]
 mov DWORD PTR [rsi+492],eax
 or eax,DWORD PTR [r15+544]
 or eax,DWORD PTR [r15+548]
 jnz cdtf_fail
 mov eax,DWORD PTR [boom_class49839+8]
 mov DWORD PTR [rsi+120],eax
 test eax,eax
 jnz cdtf_fail
 mov rax,QWORD PTR [boom_heap_ptr]
 mov QWORD PTR [rsi+32],rax
 test rax,rax
 jz cdtf_fail
 mov DWORD PTR [rsi+12],1
 mov rcx,rbx
 lea rdx,boom_class_loading_pool
 mov r8,rax
 mov r9,rsi
 mov QWORD PTR [rsi+88],r9
 call boom_class_loading_attach
 test eax,eax
 jnz cdtf_fail
'''
    def clean():
        return ' cmp DWORD PTR [rbx],0\n jne cdtf_fail\n cmp QWORD PTR [rbx+16],0\n jne cdtf_fail\n'
    def call(role, args):
        value = ''
        for i, arg in enumerate(args):
            value += (' xor eax,eax\n' if arg == '0' else ' mov '+('eax' if arg.startswith('DWORD PTR ') else 'rax')+','+arg+'\n')
            value += f' mov QWORD PTR [rsp+{48+i*8}],rax\n'
        return value + f' mov rcx,rbx\n lea rdx,[rsp+48]\n call {roles[role]["symbol"]}\n' + clean()
    def absent():
        value = f' mov rax,QWORD PTR [boom_class_loading_pool+48]\n cmp DWORD PTR [rax+{cell*4}],0\n jne cdtf_fail\n'
        value += f' mov rax,QWORD PTR [boom_class_definition_pool+24]\n add rax,{cell*32}\n'
        return value + ''.join(f' cmp QWORD PTR [rax+{i*8}],0\n jne cdtf_fail\n' for i in range(4))
    def defined():
        return f''' mov rax,QWORD PTR [boom_class_loading_pool+48]
 cmp DWORD PTR [rax+{cell*4}],{target['class_id']+1}
 jne cdtf_fail
 mov rax,QWORD PTR [boom_class_definition_pool+24]
 add rax,{cell*32}
 cmp DWORD PTR [rax+16],{target['class_id']}
 jne cdtf_fail
 cmp DWORD PTR [rax+20],2
 jne cdtf_fail
 mov rdx,QWORD PTR [rsi+72]
 cmp QWORD PTR [rax+24],rdx
 jne cdtf_fail
'''
    def passed(index):
        return f' mov DWORD PTR [rsi+{160+index*4}],1\n inc DWORD PTR [rsi+20]\n'
    text += clean() + call('system_loader', []) + ' test rax,rax\n jz cdtf_fail\n mov QWORD PTR [rsi+40],rax\n'
    text += call('platform_loader', []) + ' test rax,rax\n jz cdtf_fail\n mov QWORD PTR [rsi+48],rax\n'
    text += call('parent_loader', ['QWORD PTR [rsi+40]']) + ' cmp rax,QWORD PTR [rsi+48]\n jne cdtf_fail\n'
    text += call('unnamed_module', ['QWORD PTR [rsi+40]']) + ' test rax,rax\n jz cdtf_fail\n mov QWORD PTR [rsi+104],rax\n'
    text += f' mov rax,QWORD PTR [boom_normal_protection_domain_roots+{facts["target_PD"]["root_byte_offset"]}]\n test rax,rax\n jz cdtf_fail\n mov QWORD PTR [rsi+56],rax\n'
    text += call('pd_loader', ['QWORD PTR [rsi+56]']) + ' cmp rax,QWORD PTR [rsi+40]\n jne cdtf_fail\n'
    text += ' mov rcx,rbx\n lea rdx,boom_java_platform_properties_pool\n lea r8,cdtf_name\n'
    text += f' mov r9d,{len(name)}\n call boom_java_property_copy\n' + clean()
    text += ' test rax,rax\n jz cdtf_fail\n mov QWORD PTR [rsi+64],rax\n mov rcx,rbx\n'
    text += f' lea rdx,boom_class_bytes_match_bytes+{match["offset"]}\n mov r8d,{match["length"]}\n call cdtf_bytes\n' + clean()
    text += ' test rax,rax\n jz cdtf_fail\n mov r12,rax\n'
    # Read retention through the real inherited FMAP, then original Java APIs.
    text += ' mov rcx,QWORD PTR [rsi+40]\n mov rdx,rbx\n call '+field_map+'\n' + clean()
    text += ' test rax,rax\n jz cdtf_fail\n mov rax,QWORD PTR [rax]\n test rax,rax\n jz cdtf_fail\n mov QWORD PTR [rsi+112],rax\n'
    text += call('list_size', ['QWORD PTR [rsi+112]']) + ' mov DWORD PTR [rsi+128],eax\n'
    argv = ['QWORD PTR [rsi+40]','QWORD PTR [rsi+64]','r12','0',str(match['length']),'QWORD PTR [rsi+56]']
    def raw_call(context_offset, role='native1', wrapper=False, null_pd=False, null_bytes=False):
        values = list(argv)
        if not wrapper:
            values += ['0']
        if null_pd:
            values[5] = '0'
        if null_bytes:
            values[2] = '0'
        code = ''
        for i, arg in enumerate(values):
            code += (' xor eax,eax\n' if arg == '0' else ' mov rax,'+arg+'\n')
            code += f' mov QWORD PTR [rsp+{48+i*8}],rax\n'
        return code + f' lea rcx,[rsi+{context_offset}]\n lea rdx,[rsp+48]\n call {roles[role]["symbol"]}\n'
    # Native Context inputs are independent, kept verbatim in the report.
    for case, offset, kind, pending in [(0,256,19,0),(1,288,0,0x100000000)]:
        text += f' mov DWORD PTR [rsi+12],{case+2}\n mov DWORD PTR [rsi+{offset}],{kind}\n'
        text += f' mov rax,{pending}\n mov QWORD PTR [rsi+{offset+16}],rax\n'
        text += raw_call(offset) + ' test rax,rax\n jnz cdtf_fail\n'
        text += f' cmp QWORD PTR [rsi+{offset}],{kind}\n jne cdtf_fail\n cmp QWORD PTR [rsi+{offset+8}],0\n jne cdtf_fail\n'
        text += f' mov rax,{pending}\n cmp QWORD PTR [rsi+{offset+16}],rax\n jne cdtf_fail\n cmp QWORD PTR [rsi+{offset+24}],0\n jne cdtf_fail\n'
        text += absent() + passed(case)
    text += ' mov DWORD PTR [rsi+12],4\n' + raw_call(320,'define_wrapper',wrapper=True)
    text += ' test rax,rax\n jnz cdtf_fail\n cmp DWORD PTR [rsi+320],20\n jne cdtf_fail\n' + absent() + passed(2)
    text += ' mov DWORD PTR [rsi+12],5\n mov rcx,rbx\n lea rdx,boom_class_define_builtin_pool\n'
    text += f' mov r8d,{obj["class_id"]}\n xor r9d,r9d\n call boom_class_define_bootstrap_root\n' + clean()
    text += ' test rax,rax\n jz cdtf_fail\n mov QWORD PTR [rsi+80],rax\n' + passed(3)
    text += ' mov DWORD PTR [rsi+12],6\n' + raw_call(352,null_pd=True)
    text += ' test rax,rax\n jnz cdtf_fail\n cmp DWORD PTR [rsi+352],20\n jne cdtf_fail\n' + absent() + passed(4)
    text += ' mov DWORD PTR [rsi+12],7\n' + call('define_wrapper',argv)
    text += ' test rax,rax\n jz cdtf_fail\n mov QWORD PTR [rsi+72],rax\n' + defined()
    text += call('class_loader',['QWORD PTR [rsi+72]']) + ' cmp rax,QWORD PTR [rsi+40]\n jne cdtf_fail\n'
    text += call('class_module',['QWORD PTR [rsi+72]']) + ' cmp rax,QWORD PTR [rsi+104]\n jne cdtf_fail\n'
    text += call('list_size',['QWORD PTR [rsi+112]'])
    text += ' mov DWORD PTR [rsi+132],eax\n mov edx,DWORD PTR [rsi+128]\n inc edx\n cmp eax,edx\n jne cdtf_fail\n'
    text += call('list_get',['QWORD PTR [rsi+112]','DWORD PTR [rsi+128]'])
    text += ' cmp rax,QWORD PTR [rsi+72]\n jne cdtf_fail\n' + passed(5)
    text += ' mov DWORD PTR [rsi+12],8\n' + call('loaded_wrapper',['QWORD PTR [rsi+40]','QWORD PTR [rsi+64]'])
    text += ' cmp rax,QWORD PTR [rsi+72]\n jne cdtf_fail\n mov QWORD PTR [rsi+136],rax\n' + passed(6)
    text += ' mov DWORD PTR [rsi+12],9\n' + raw_call(384,'define_wrapper',wrapper=True)
    text += ' test rax,rax\n jnz cdtf_fail\n cmp DWORD PTR [rsi+384],20\n jne cdtf_fail\n' + defined()
    text += call('list_size',['QWORD PTR [rsi+112]']) + ' cmp eax,DWORD PTR [rsi+132]\n jne cdtf_fail\n' + passed(7)
    text += ' mov DWORD PTR [rsi+12],10\n mov rax,QWORD PTR [rsi+48]\n mov QWORD PTR [rsp+48],rax\n mov rax,QWORD PTR [rsi+64]\n mov QWORD PTR [rsp+56],rax\n'
    text += f' lea rcx,[rsi+416]\n lea rdx,[rsp+48]\n call {roles["loaded_wrapper"]["symbol"]}\n test rax,rax\n jnz cdtf_fail\n cmp DWORD PTR [rsi+416],20\n jne cdtf_fail\n' + passed(8)
    text += ' mov DWORD PTR [rsi+12],11\n' + raw_call(448,null_bytes=True)
    text += ' test rax,rax\n jnz cdtf_fail\n cmp DWORD PTR [rsi+448],4\n jne cdtf_fail\n' + defined() + passed(9)
    text += ''' cmp DWORD PTR [rsi+20],10
 jne cdtf_fail
 mov DWORD PTR [rsi+16],1
 jmp cdtf_finish
cdtf_fail:
 mov DWORD PTR [rsi+28],1
 cmp DWORD PTR [rbx],0
 jne cdtf_finish
 cmp QWORD PTR [rbx+16],0
 jne cdtf_finish
 mov DWORD PTR [rbx],7
cdtf_finish:
 mov eax,DWORD PTR [r15+544]
 mov DWORD PTR [rsi+496],eax
 mov eax,DWORD PTR [r15+548]
 mov DWORD PTR [rsi+500],eax
 mov eax,DWORD PTR [r15+552]
 mov DWORD PTR [rsi+504],eax
 mov eax,DWORD PTR [boom_class49839+8]
 mov DWORD PTR [rsi+124],eax
 mov rax,QWORD PTR [rbx]
 mov QWORD PTR [rsi+224],rax
 mov rax,QWORD PTR [rbx+8]
 mov QWORD PTR [rsi+232],rax
 mov rax,QWORD PTR [rbx+16]
 mov QWORD PTR [rsi+240],rax
 mov rax,QWORD PTR [rbx+24]
 mov QWORD PTR [rsi+248],rax
 call cdtf_write
 test eax,eax
 jz cdtf_write_failed
 mov eax,DWORD PTR [rsi+16]
 jmp cdtf_done
cdtf_write_failed:
 cmp DWORD PTR [rbx],0
 jne cdtf_no_success
 cmp QWORD PTR [rbx+16],0
 jne cdtf_no_success
 mov DWORD PTR [rbx],7
cdtf_no_success:
 xor eax,eax
cdtf_done:
 add rsp,160
 pop r15
 pop r14
 pop r13
 pop r12
 pop rdi
 pop rsi
 pop rbx
 ret
boom_class_define_fixture ENDP
END
'''
    return text, dict(schema='class_define_builtin_fixture_ASM_contract_v1',
        report_file='class-define-fixture.bin', report_bytes=1024, report_magic=0x46444243,
        actual_cases=10, expected_success_mask=[1]*10, target_cell=cell,
        target_CID=target['class_id'], Object_CID=obj['class_id'],
        defining_loader=target['defining_loader'], target_original_bytes=match['length'],
        inherited_classes_FMAP=field_map, retention_via_original_ArrayList_getters=True,
        Native_output_only=True, no_host_Java_field_or_state_writes=True, GC_executed=False,
        independent_Context_offsets=[256,288,320,352,384,416,448],
        main_Context_snapshot_offset=224, Main_before_after_required_zero=True,
        required_exports=sorted(exports), required_imports=sorted(procs|data),
        actual_machine_or_original_Java_execution=False)


def prepare(matcher_path, output, definition_source=None, entry_source=None):
    output = Path(output).resolve()
    require(not output.exists() and output != ROOT / '.boom' and output.is_relative_to(ROOT / '.boom'),
        'Fresh ignored project output required')
    matcher_ref = artifact(matcher_path)
    facts, inputs, catalogue = original_facts(matcher_ref)
    inputs += [artifact(__file__), artifact(SOURCE_API), artifact(ABI), artifact(STATE_ABI),
        artifact(CURRENT / 'build.json'), artifact(CURRENT / 'metadata.json'), artifact(CURRENT / 'composition.json'),
        artifact(G229 / 'actual-run-handoff-a.json'), artifact(G229 / 'prepare-component.py'),
        artifact(G229 / 'runner.py'), artifact(LIFECYCLE / 'component.asm'), artifact(LIFECYCLE / 'lifecycle-metadata.json')]
    before = unique_refs(inputs)
    contract = native_contract_tests(facts, catalogue)
    build = read(artifact(CURRENT / 'build.json'))
    require(build['linked'] is True and build['objects'] == 389 and build['root_spans'] == 48
        and build['runtime']['digest']['sha256'] == '572f28fac6ccf9851eca128929698c8d60c55d8b102972041f7f89a8dba05a26',
        'Actual current 389 graph and v143 runtime')
    history = read(artifact(G229 / 'actual-run-handoff-a.json'))
    require(history['verified'] and history['actual_cases'] == 10
        and history['actual_original_Java_and_native_Frame_calls'] == 126
        and history['actual_cleanup']['verified'] is True, 'Real original G229 loader/VM lifecycle evidence')
    definition_ref, definition_review, model = None, None, None
    if definition_source is not None:
        definition_ref, model, definition_inputs, definition_review = definition_source_tests(definition_source, facts)
        before = unique_refs(before + definition_inputs)
        definition_receipt = read(definition_ref)
        add_source_ref = definition_receipt['inputs']['original_addClass_body']
        add_source = checked(add_source_ref).read_text(encoding='utf-8')
        field_maps = set(re.findall(r'\bcall (boom_field_map[0-9]+)\b', add_source))
        require(len(field_maps) == 1 and add_source.count('_body PROC FRAME') == 1,
            'Actual original addClass has one source-owned inherited classes field-map')
        facts['retention_field_map'] = field_maps.pop()
        facts['retention_original_Source'] = add_source_ref
    entry, transform, fixture, fixture_contract, diagnostics, diagnostics_inverse = None, None, None, None, None, None
    if entry_source is not None:
        require(model is not None, 'Frozen definition Source cohort required for an executable fixture Source')
        entry_ref = artifact(entry_source)
        require(entry_ref == artifact(ROOT / '.boom/plugin-cache-lambda-integration-v711-a/support-machine-b/hidden-definition-entry/actual.asm'),
            'Only the actual current 389 original entry may be transformed')
        entry, transform = entry_transform(checked(entry_ref))
        fixture, fixture_contract = fixture_assembly(facts, model)
        metadata = read(artifact(CURRENT / 'metadata.json'))
        diagnostic_unit, = [unit for unit in metadata['units'] if unit['role'] == 'remaining-original-diagnostics']
        diagnostic_ref = diagnostic_unit['assembly']
        diagnostics, diagnostics_inverse = diagnostics_transform(checked(diagnostic_ref),
            [facts['methods']['native1']['method'], facts['methods']['loaded_native']['method']])
        before = unique_refs(before + [entry_ref, diagnostic_ref])
    # The old lifecycle has no new definition ledger. Rebinding old root counts
    # or merely observing an Object mirror cannot manufacture predefinition.
    old_lifecycle = checked(artifact(LIFECYCLE / 'component.asm')).read_text(encoding='utf-8')
    require('call boom_class_definition_commit' not in old_lifecycle
        and 'call boom_class_define_bootstrap_root' not in old_lifecycle,
        'Historical G229 is not the new bootstrap-definition operation')
    plan = dict(schema='class_define_builtin_real_Java_fixture_plan_v1', Source_only=True,
        Source_epoch=facts['Source_epoch'], type_capacity=facts['type_capacity'],
        current_build=artifact(CURRENT / 'build.json'), definition_source=definition_ref,
        original_facts=facts, native_contract=contract, definition_Source_review=definition_review,
        cases=integration_cases(facts),
        required_exports=sorted({m['symbol'] for m in facts['methods'].values()} | {
            'boom_class_define_builtin', 'boom_class_define_bootstrap_root', 'boom_class_define_builtin_pool',
            'boom_class_definition_pool', 'boom_class_loading_pool', 'boom_class_loading_find_pool',
            'boom_java_class_pool', 'boom_runtime_type_map', 'boom_heap_ptr',
            'boom_class_protection_domain_pool', 'boom_normal_protection_domain_roots'}),
        fixture_order=[
            'Reuse the current389 actual EXE objects; replace only the exact current entry Main call, the old two diagnostic PROC owners, and the explicit new Source-owned components.',
            'Open a current Source-bound ASM VM lifecycle: real nonmoving heap, roots, Frame/TLS owners and original System phases1/2/3.',
            'Complete the original normal ProtectionDomain factories/startup publication and the actual current root consumer; do not write Java fields or Access roots from host.',
            'Call original getSystemClassLoader/getPlatformClassLoader and getter-check identities, parent and real unnamed module.',
            'Attach the Core to the same actual heap with a fresh cookie; entries, coverage and definition banks initially zero.',
            'Before predefinition, run the missing-parent negative and prove no target publication/retention.',
            'Run the separately Source-proved VM Object root predefinition through real reserve/mirror/CLPD/root/link/commit work.',
            'Read the existing real factory PD root for the target group; getter-check its actual loader and CodeSource and require CLPD identity.',
            'Create byte[] with boom_array_new and boom_array_store; create Strings via original constructor or actual property factory, with no Java-field stores.',
            'Call the original native Frame entry with all seven argv slots, observe original addClass and strict commit, then call original findLoadedClass0.',
            'Run duplicate and failing-input/pending cases with exact before/after state and retention observations.',
            'Use fresh VM lifetimes for independent positives; quiesce and close preserving first Context and all actual cleanup results.'],
        machine_admission_requirements=[
            'Current component Source/COFF/PE, pdata/xdata and IAT proof binds every new function and actual original method owner.',
            'The complete current389 process entry/System123/PD/root/teardown Source is retained, with a complete inverse of only the Main-call replacement; old G229 is historical evidence only.',
            'Bootstrap Object binds original Class-format/Code verification and actual AOT Object methods/TYPE/RTYP, loader0 java.base module root, hierarchy and registered root retention.',
            'No stub addClass, host state2, fabricated loader/mirror/PD, or Source-only table is accepted as a successful definition.',
            'Original seven-slot native success does not alone prove the public Java preDefineClass/postDefineClass path or a game startup.'],
        prepared_for_machine_execution=False, Native_executed=False, original_Java_executed=False,
        original_Class_definition_admitted=False, original_Java_define_wrapper_admitted=False,
        full_game_ready=False, coverage=[0, 0, 0],
        outstanding=['Current389 EXE fixture and new native/state/bootstrap components need actual machine admission and an opt-in Root Native fixture run.'])
    for ref in before:
        checked(ref)
    output.mkdir(parents=True)
    if entry is not None:
        plan['entry_assembly'] = save(output / 'entry.asm', entry)
        plan['entry_transform'] = save(output / 'entry-Source-inverse.json', transform)
        plan['fixture_assembly'] = save(output / 'fixture.asm', fixture)
        plan['fixture_contract'] = save(output / 'fixture-contract.json', fixture_contract)
        plan['diagnostics_assembly'] = save(output / 'remaining-diagnostics.asm', diagnostics)
        plan['diagnostics_transform'] = save(output / 'diagnostics-Source-inverse.json', diagnostics_inverse)
        require(checked(plan['entry_assembly']).read_bytes() == entry.encode()
            and checked(plan['fixture_assembly']).read_bytes() == fixture.encode()
            and checked(plan['diagnostics_assembly']).read_bytes() == diagnostics.encode(),
            'Emitted assembler files must be exact plain Source bytes')
        plan['fixture_Source_ready_for_ML'] = True
        plan['actual_EXE_case_count'] = fixture_contract['actual_cases']
    facts_ref = save(output / 'original-Java-facts.json', facts)
    plan_ref = save(output / 'fixture-plan.json', plan)
    receipt = dict(schema='class_define_builtin_fixture_Source_tests_v1', verified=True, Source_only=True,
        facts=facts_ref, fixture_plan=plan_ref, input_count=len(before), inputs=before,
        inputs_before_after_equal=True, negative_Source_cases=len(contract['negative_cases']),
        planned_integration_cases=len(plan['cases']), native_or_Java_execution_attempted=False,
        ML_LINK_Native_JVM_GPU_Git_executed=False, original_Class_definition_admitted=False,
        full_game_ready=False)
    save(output / 'verification.json', receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--matcher-source', type=Path, default=DEFAULT_MATCHER)
    parser.add_argument('--definition-source', type=Path)
    parser.add_argument('--entry-source', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    receipt = prepare(args.matcher_source, args.output, args.definition_source, args.entry_source)
    print(json.dumps(dict(verified=receipt['verified'], Source_only=True,
        verification=artifact(args.output / 'verification.json'), inputs=receipt['input_count'],
        planned_integration_cases=receipt['planned_integration_cases'], Native_executed=False)))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
