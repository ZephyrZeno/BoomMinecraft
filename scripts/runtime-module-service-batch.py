"""Build the JRT loading tables for a service implemented by subclassing.

Uses the locked module descriptor and the original provider and bootstrap
class records. A definition permits normal assembly loading. It never publishes
a Class, installs an implementation or marks initialization as successful.
"""
import hashlib
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'service_loading', Path(__file__).with_name('runtime-module-class-loading-source.py'))
LOADING = importlib.util.module_from_spec(spec)
spec.loader.exec_module(LOADING)
MODULE = LOADING.Q
DIRECTORY = MODULE.Q.load('named-generated-class-loading-source')
CONSTRUCTORS = MODULE.Q.load('original-constructor-family-linked')
require = LOADING.need


def service(provider, parent, descriptor, raw):
    """Resolve the constructor of a direct, public service subclass."""
    origin = provider['runtime_module_origin']
    require(descriptor == origin['descriptor'] and descriptor['name'] == origin['module_name']
            and origin['source_id'] == 'jdk:' + descriptor['name']
            and provider['original_origin']['source_id'] == origin['source_id']
            and provider['original_origin']['loader'] == 'platform'
            and origin['original_Class_SHA256'] == provider['original_Class_SHA256']
            == hashlib.sha256(raw).hexdigest(), 'Different module or provider bytes')
    source = DIRECTORY.N.I.Source(raw)
    require(source.name == provider['name'] == origin['name'] and source.access == provider['access']
            and source.access & 0xa601 == 1 and source.parent == parent['name']
            and not source.interfaces and provider['dependencies'] == [parent['class_id']]
            and provider['VM_Classfile_parent'] == parent['class_id']
            and provider['class_id'] != parent['class_id'],
            'Expected a public concrete provider with a direct service superclass')
    require(parent['loader'] == parent['module'] == 0 and parent['definition_policy'] == 5
            and parent['original_origin']['source_id'] == 'jdk:java.base'
            and parent['original_origin']['loader'] == 'bootstrap'
            and parent['access'] & 0xa211 == 1, 'Expected a bootstrap service superclass')
    declarations = [row['providers'] for row in descriptor['provides'] if row['service'] == source.parent]
    require(len(declarations) == 1 and declarations[0].count(source.name) == 1,
            'Expected a single matching service declaration')
    methods = provider['methods']
    require(len(methods) == len(source.methods)
            and [m['method_id'] for m in methods] == provider['original_method_ids']
            and len(set(provider['original_method_ids'])) == len(methods),
            'Incomplete provider method inventory')
    constructors = []
    for index, (m, decl) in enumerate(zip(methods, source.methods)):
        require(m['slot'] == index and all(m[k] == decl[k] for k in ('name', 'descriptor', 'access')),
                'Changed provider method declaration')
        if decl['name'] == 'provider' and decl['access'] & 9 == 9 and decl['descriptor'].startswith('()'):
            raise ValueError('Static service provider factory needs separate resolution')
        if (decl['name'], decl['descriptor']) == ('<init>', '()V'):
            code = source.code(decl)
            require(decl['access'] & 0x50f == 1 and code and m['Code_present']
                    and m['compiler']['id'] == m['method_id']
                    and m['compiler']['code_sha256'] == hashlib.sha256(code['bytes']).hexdigest(),
                    'Expected a public no-argument Java constructor')
            constructors.append(m['method_id'])
    require(len(constructors) == 1, 'Ambiguous or absent provider constructor')
    return dict(service=source.parent, provider=source.name, class_id=provider['class_id'],
                parent_id=parent['class_id'], constructor=constructors[0])


def _binding(provider, parent, module_info):
    origin = provider['runtime_module_origin']
    require(hashlib.sha256(module_info.read_bytes()).hexdigest() == origin['original_module_info_SHA256'],
            'Original module-info bytes required')
    raw = DIRECTORY.N.A.checked(provider['original_Class'])
    parent_bytes = DIRECTORY.N.A.checked(parent['original_Class']).read_bytes()
    superclass = DIRECTORY.N.I.Source(parent_bytes)
    require(superclass.name == parent['name'] and superclass.access == parent['access']
            and hashlib.sha256(parent_bytes).hexdigest() == parent['original_Class_SHA256'],
            'Service superclass identity differs')
    return service(provider, parent, MODULE.M.descriptor(module_info), raw.read_bytes())


def constructor_plan(directory, update, selected, uids, *, binding, provider, parent, module_info):
    """Bind the service selected by the module descriptor to its compiled constructor."""
    actual = _binding(provider, parent, module_info)
    require(binding == actual, 'Different service binding')
    plan = CONSTRUCTORS.plan(directory, update, selected, uids)
    uid = actual['constructor']
    rows = [site['row'] for site in plan['sites'] if site['row']['method'] == uid]
    require(len(rows) == 1, 'Missing service constructor in this batch')
    row = rows[0]
    slot = provider['original_method_ids'].index(uid)
    method = provider['methods'][slot]
    require(row['owner'] == actual['class_id'] and row['slot'] == slot
            and row['modifiers'] == method['access'] and not row['noninstantiable']
            and row['descriptor'] == '()V' and not row['parameters']
            and row['source_sha256'] == provider['original_Class_SHA256']
            and row['code_sha256'] == method['compiler']['code_sha256'],
            'Constructor does not match the original service provider')
    return plan


def append(definition, book, rows, blob, archive, *, provider, parent, module_info,
           previous, retained, epoch):
    """Extend one immutable generation and rebase old archive and JRT indices."""
    binding = _binding(provider, parent, module_info)
    if retained:
        expected = LOADING.data_model(definition, retained, matcher_book=book, matcher_rows=rows,
                                      matcher_blob=blob)
        require(expected == previous, 'Stale retained JRT data')
    else:
        require(previous is None, 'Missing retained JRT classes')
    old = {row['class_id']: row for row in definition['rows']}
    pid = parent['class_id']
    if pid in old:
        entry = old[pid]
        require(entry == MODULE.Q.definition_row(parent, matcher_index=entry['matcher_index'],
                                                  dependency_first=entry['dependency_first']),
                'Existing service definition differs')
    updated, matcher, packed, data = MODULE.append_definitions(
        definition, book, rows, blob, [provider], epoch=epoch,
        bootstrap_records=[] if pid in old else [parent])
    order = MODULE.Q.dependency_order(updated, [pid])
    rebased = MODULE.Q.reindex_archive(archive, definition, updated)
    model = LOADING.data_model(updated, [*retained, provider], matcher_book=matcher,
                               matcher_rows=packed, matcher_blob=data)
    return dict(binding=binding, bootstrap_order=order, definition=updated, book=matcher,
                rows=packed, blob=data, archive=rebased, model=model)
