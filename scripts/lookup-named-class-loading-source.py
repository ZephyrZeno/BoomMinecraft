"""Bind one translated named Lookup class to exact bootstrap dependencies.

This emits immutable directories only. Runtime publication is possible solely
through the definition transaction. Never manufacture a loaded Class entry.
"""
import hashlib
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('lookup_'+name, Path(__file__).with_name(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = load('named-generated-class-loading-source')
O = load('bootstrap-original-class-source')
need = L.need


def qualify(record, members, translation, proof, capture, epoch):
    cid = record['type_id']
    host = proof['lookup_type_id']
    mirror = record['class_mirror']
    origin = record['source_refs']
    name = record['raw_class_name']
    file = record['class_file']
    raw = L.N.A.checked(file).read_bytes()
    klass = L.N.I.Source(raw)
    need(proof['schema'] == 'captured_lookup_species_v1' and proof['verified'] and
         translation['verified'] and capture['verified'] and capture['complete_original_arguments_observed'] and
         translation['actual_parent'] == origin['actual_parent'] == capture['parent_build'] and
         translation['actual_PE'] == origin['actual_PE'] and
         proof['parent_seal_sha256'] == translation['actual_parent']['digest']['sha256'] and
         proof['source_epoch'] == str(epoch) and proof['actual_observation_proof'] == capture['actual_observation_proof'] and
         translation['capture'] == origin['current_request'] and
         translation['capture']['digest']['sha256'] == proof['capture_sha256'] and
         translation['definition_source'] == origin['lookup_definition'] and
         translation['emission'] == origin['compiler_emission'] and translation['links'] == origin['compiler_links'],
         'Original Lookup request, translation and immutable parent must agree')
    need(file == capture['classfile'] and len(raw) == capture['source_byte_array']['payload'] == capture['length'] and
         proof['class_file_sha256'] == record['source_sha256'] == hashlib.sha256(raw).hexdigest() and
         name == proof['raw_class_name'] == capture['name']['text'] == klass.name and
         (klass.access, klass.interfaces) == (0x30, []) and name.rpartition('/')[0] == klass.parent.rpartition('/')[0] and
         mirror == dict(type_id=cid, superclass=host, loader=0, module=0, flags=1, raw_access=klass.access,
                        major=65, component=None) and record['access_domain_alias'] == cid and
         proof['loader'] == 'bootstrap' and proof['module'] == 'java.base' and
         proof['hidden'] is record['hidden'] is record['class_data_present'] is False and
         proof['definition_flags'] == record['definition_flags'] == capture['definition_flags'] == 4 and
         not record['initializer'] and not record['pending_provider_methods'],
         'Only a qualified, final, ordinary bootstrap subclass without initialization is supported')
    lookup = capture['lookup_class']
    need((lookup['represented_type_id'], lookup['loader_index'], lookup['module_index'], lookup['class_flags']) ==
         (host, 0, 0, 1) and capture['offset'] == capture['initialize'] == 0 and
         capture['loader_argument']['oop'] == capture['protection_domain']['oop'] == capture['class_data']['oop'] == 0 and
         capture['argv'] == [0, lookup['oop'], capture['name']['oop'], capture['source_byte_array']['oop'],
                             0, len(raw), 0, 0, 4, 0] and all(capture['argv'][1:4]),
         'Full exact bootstrap defineClass0 arguments required')
    package = members['package_identity']
    need(package['name'] == name.rpartition('/')[0] and package['loader'] == 0 and not package['new_package'] and
         members['lookup_loader'] == members['lookup_module'] == 0 and members['effective_nest_host'] == cid and
         len(klass.methods) == len(record['methods']) == len(members['members']) == len(translation['methods']) and
         len(members['constructors']) == 1, 'Original runtime package and complete member catalogue required')
    for i, (method, member, compiled, source) in enumerate(zip(
            record['methods'], members['members'], translation['methods'], klass.methods)):
        code = klass.code(source)['bytes']
        need(method['class_id'] == cid and method['ordinal'] == member['declared_slot'] == i and
             method['id'] == member['method_uid'] == compiled['method_uid'] and
             method['name'] == member['name'] == source['name'] == compiled['method'] and
             method['descriptor'] == member['descriptor'] == source['descriptor'] and
             method['access'] == member['access'] == source['access'] and
             method['code_length'] == compiled['code_bytes'] == len(code) and
             method['code_sha256'] == member['Code_SHA256'] == hashlib.sha256(code).hexdigest() and
             compiled['original_pcs'] == [op['pc'] for op in L.N.I.stream(code)],
             'Lookup method declaration, Code or translated PC set differs')
    return dict(class_id=cid, lookup_type_id=host, lookup_name=klass.parent, lookup_hash=proof['lookup_host_sha256'],
                package=package['id'], class_hash=record['source_sha256'], name=name,
                method_uids=[m['id'] for m in record['methods']], definition_flags=4)


def admit(definition, facts):
    """Restrict policy 8 to the newly appended identity. Preserve every other row."""
    cid, host = facts['class_id'], facts['lookup_type_id']
    rows = {r['class_id']: r for r in definition['rows']}
    need(len(rows) == len(definition['rows']) and cid == definition['type_capacity'] - 1 and
         definition['rows'][-1]['class_id'] == cid and host in rows and host < cid,
         'Unique generated tail with an existing lookup host required')
    item, parent = rows[cid], rows[host]
    order = O.dependency_order(definition, [host])
    need(parent['policy'] == 5 and parent['name'] == facts['lookup_name'] and
         parent['original_Class_SHA256'] == facts['lookup_hash'] and parent['PD_alias_owner'] == host and
         parent['runtime_package'] == item['runtime_package'] == facts['package'] and
         item['defining_loader'] == item['module'] == 0 and item['parent'] == host and
         item['dependencies'] == [host] and item['dependency_count'] == 1 and
         item['PD_alias_owner'] == cid and item['original_Class_access'] == 0x30 and
         item['name'] == facts['name'] and item['original_Class_SHA256'] == facts['class_hash'] and
         item['ordinary_generated'] and item['executable_admission_pending'] and item['policy'] == 0 and
         not item['definition_state_initialized'] and not parent['definition_state_initialized'],
         'Unpublished named subclass and same-package java.base bootstrap parent required')
    new = dict(item, policy=8, executable_admission_pending=False, lookup_type_id=host,
               lookup_strong_link_required=True, class_initialization_requested=False)
    return dict(definition, rows=definition['rows'][:-1]+[new]), order


def project(*, namespace, record, members, translation, capture, proof, tables, definition, book,
            matcher_rows, matcher_blob, archive, originals, intermediate, epoch):
    facts = qualify(record, members, translation, proof, capture, definition['Source_epoch'])
    need(epoch != definition['Source_epoch'], 'Final directory epoch must be fresh')
    result = L.append_directories(namespace=namespace, record=record, members=members, tables=tables,
                                  definition=definition, book=book, matcher_rows=matcher_rows,
                                  matcher_blob=matcher_blob, epoch=intermediate)
    model, directory, rows, blob = O.append_definitions(result['definition'], result['book'],
        result['matcher_rows'], result['matcher_blob'], originals, epoch=epoch)
    admitted, order = admit(model, facts)
    need({r['class_id'] for r in originals} <= set(order), 'Unrelated bootstrap definitions are forbidden')
    indices = L.validate_matcher(directory, rows, blob)
    L.validate_definition(admitted, directory, indices)
    archive_view = O.reindex_archive(archive, definition, admitted)
    result.update(definition=admitted, book=directory, matcher_rows=rows, matcher_blob=blob, archive=archive_view)
    result['proof'].update(qualification=facts, bootstrap_dependency_order=order, definition_policy=8,
        matcher_index=indices[facts['class_id']], executable_admission_pending=False,
        reindexed_existing_matcher_rows=sum(indices[r['class_id']] != r['matcher_index'] for r in definition['rows']),
        actual_graph_installed=False, runtime_publication_verified=False)
    return result
