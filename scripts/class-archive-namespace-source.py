"""Rebind a frozen original-class archive after an append-only hidden Lambda.

The full old JCLS row prefix, named registry, Class bytes and archive definition
rows stay exact. A fresh namespace epoch is shared by registry/definition/archive
and both Manifest pools. Outputs are Source only; machine and VM admission are
separate and must bind the new metadata objects and registered roots.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = load('namespace_archive_data', ROOT / 'scripts/class-shared-archive-source.py')
F = load('namespace_archive_family', ROOT / 'scripts/class-archive-family-source.py')
D = load('namespace_archive_definition', ROOT / 'scripts/class-define-builtin-source.py')
M = load('namespace_archive_manifest', ROOT / 'scripts/class-archive-manifest-source.py')
need = A.need


def row_prefix(text, count):
    label = 'boom_java_class_records LABEL BYTE\n'
    need(text.count(label) == 1, 'Whole unique JCLS directory')
    return ''.join(text.split(label, 1)[1].splitlines(keepends=True)[:count * 3])


def appended_namespace(old, new, generated):
    need(new['all_normal_additions'] == old['all_normal_additions'] + [generated]
         and new['new_normal_additions'] == [generated]
         and new['all_slots'] == old['all_slots'] and new['templates'] == old['templates'],
         'Only one explicitly recorded ordinary hidden Lambda; old HCD/normal records remain exact')
    need(generated['type_id'] == generated['class_id'] == old['type_capacity']
         and [m['id'] for m in generated['methods']] == list(range(old['method_capacity'], old['method_capacity'] + 3))
         and [f['id'] for f in generated['layout']['fields']] == list(range(old['field_capacity'], new['field_capacity']))
         and new['type_capacity'] == old['type_capacity'] + 1
         and new['method_capacity'] == old['method_capacity'] + 3
         and new['field_capacity'] == old['field_capacity'] + len(generated['layout']['fields'])
         and new['runtime_rows'] == old['runtime_rows'] + 1,
         'Exact free namespace tails and one runtime row, without ID reuse')


def validate_new_jcls_row(actual, generated):
    mirror = generated['class_mirror']
    need(actual == dict(present=True, **{key: mirror[key] for key in
         ('component', 'superclass', 'loader', 'module', 'flags', 'raw_access', 'major')})
         and mirror['type_id'] == generated['type_id'] and mirror['flags'] & 2
         and mirror['loader'] == D.LOADERS[generated['origin']['loader']],
         'Every new JCLS field equals the exact generated hidden Class mirror record')


def validate_registry_binding(actual_ref, definition_source, definition, old_namespace, type_count, name_count):
    need(actual_ref == definition_source['inputs']['registry_data'],
         'The retained named directory is exactly the registry used to qualify every old definition NameID')
    need(type_count == definition['type_capacity'] == old_namespace['type_capacity']
         and name_count == definition['name_capacity'] and definition['loader_count'] == 3,
         'Exact old registry type/name/loader dimensions before hidden append')


def prepare(args):
    X = A.Inputs()
    for name, path in [('Source_API', __file__), ('archive_API', A.__file__), ('family_API', F.__file__),
                       ('definition_API', D.__file__), ('Manifest_API', M.__file__)]:
        X.pin(name, path)
    parent, definition, archive = F.validate(args.family_source)
    X.pin('parent_family', args.family_source)
    old_definition_source = X.read('parent_definition_Source', parent['definition_Source'])
    old = X.read('old_namespace', parent['namespace'])
    new = X.read('new_namespace', args.namespace)
    generated = X.read('generated_record', args.record)
    source = X.read('Lambda_Source', args.lambda_source)
    need(source['schema'] == 'exact_scalar_capture_noarg_reference_Lambda_Source_v1' and source['verified']
         and source['Source_only'] and source['inputs_before_after_equal']
         and source['namespace'] == parent['namespace']
         and source['outputs']['generated_record'] == X.refs['generated_record'],
         'The appended record is the exact original-source-qualified Lambda proposal')
    for index, ref in enumerate(source['inputs']):
        X.pin('Lambda_input/' + str(index), ref)
    need(new['old_namespace'] == parent['namespace'], 'Append belongs to the actual current archive namespace')
    appended_namespace(old, new, generated)
    old_jcls = X.pin('old_JCLS', parent['inputs']['actual_JCLS_Source']).read_text(encoding='utf-8')
    new_jcls = X.pin('new_JCLS', args.jcls_source).read_text(encoding='utf-8')
    need(row_prefix(old_jcls, old['type_capacity']) == row_prefix(new_jcls, old['type_capacity']),
         'Every old actual JCLS row stays byte-identical, including flags, names, module and loader')
    P = X.module('registry_emitter', ROOT / '.boom/classloader-loaded-integration-v712-a/prepare-registry-data-source.py')
    P.CAP = new['type_capacity']
    jcls = P.parse_jcls(new_jcls)
    cid = generated['type_id']
    validate_new_jcls_row(jcls[cid], generated)
    registry = X.read('parent_registry', args.registry_source)
    need(registry['verified'] and registry['Source_only'] and registry['Source_epoch'] == parent['Source_epoch']
         and registry['coverage'] == [0, 0, 0] and registry['all_entries_initial_zero'], 'Exact empty original registry Source')
    tables = {key: X.pin('registry_table/' + key, ref).read_bytes()
              for key, ref in registry['binary_table_witnesses'].items()}
    unpack = lambda fmt, data: list(struct.iter_unpack(fmt, data))
    types = unpack('<4I', tables['type_rows'])
    names = unpack('<4I', tables['name_rows'])
    validate_registry_binding(X.refs['parent_registry'], old_definition_source, definition, old, len(types), len(names))
    units = [row[0] for row in unpack('<H', tables['name_units'])]
    maps = {key: [row[0] for row in unpack('<I', tables['G_' + key + '_name_ids'])]
            for key in ('boot', 'platform', 'application')}
    model = dict(epoch=parent['Source_epoch'], names=[None] * len(names), name_rows=names,
                 all_units=units, mappings=maps, type_rows=types)
    P.CAP = old['type_capacity']
    original_registry = ''.join(P.asm_lines(model))
    need(len(types) == old['type_capacity'] and original_registry.encode('ascii') ==
         X.pin('parent_registry_assembly', registry['assembly']).read_bytes(), 'Whole original registry data replay')
    # The current namespace and actual new JCLS both participate in the epoch;
    # this is not a capacity edit retaining an old namespace guard.
    epoch_digest = hashlib.sha256(json.dumps(X.refs, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    epoch = int.from_bytes(bytes.fromhex(epoch_digest[:16]), 'little') or 1
    need(epoch != parent['Source_epoch'], 'New append has a fresh immutable namespace epoch')
    out = args.output.resolve()
    need(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored Source output')
    out.mkdir(parents=True)
    save = lambda name, value: A.save(out / name, value)
    updated_types = types + [(0xffffffff, jcls[cid]['loader'], 4, 0)]
    new_tables = {**tables, 'type_rows': b''.join(struct.pack('<4I', *row) for row in updated_types)}
    witnesses = {key: save(key + '.bin', raw) for key, raw in new_tables.items()}
    P.CAP = new['type_capacity']
    registry_text = ''.join(P.asm_lines({**model, 'epoch': epoch, 'type_rows': updated_types}))
    registry_assembly = save('registry-data.asm', registry_text)
    old_archive_source = X.read('parent_archive_Source', parent['archive_Source'])
    old_matcher = X.read('parent_matcher_Source', parent['matcher_Source'])
    book = X.read('parent_matcher_book', old_matcher['book'])
    matcher_rows = X.pin('matcher_rows', book['rows']).read_bytes()
    matcher_blob = X.pin('matcher_blob', book['blob']).read_bytes()
    archive_names = X.pin('archive_names', old_archive_source['outputs']['names']).read_bytes()
    updated_book = {**book, 'Source_epoch': epoch, 'type_capacity': new['type_capacity']}
    book_ref = save('matcher-book.json', updated_book)
    updated_definition = {**definition, 'Source_epoch': epoch, 'type_capacity': new['type_capacity']}
    definition_model = save('definition-model.json', updated_definition)
    definition_assembly = save('definition-data.asm', F.wrap_data_directives(D.data_assembly(
        updated_definition, matcher_rows, matcher_blob, add_class_entry=updated_definition['original_addClass_entry']))[0])
    updated_archive = copy.deepcopy(archive)
    updated_archive.update(Source_epoch=epoch, namespace=X.refs['new_namespace'])
    old_manifest_bridge = updated_archive.pop('Manifest_factory_definition_Source_bridge', None)
    updated_archive['previous_Manifest_factory_definition_Source_bridge'] = old_manifest_bridge
    updated_archive['namespace_append_source'] = dict(namespace=X.refs['new_namespace'], new_JCLS=X.refs['new_JCLS'],
        parent_family=X.refs['parent_family'], previous_Source_epoch=parent['Source_epoch'], Source_epoch=epoch,
        original_definition_rows_unchanged=True, machine_and_VM_admission_granted=False)
    old_manifest_refs = [old_archive_source['inputs']['Manifest_Source'], *archive.get('embedded_manifest_sources', [])]
    manifest_data = []
    by_pool = {}
    for index, ref in enumerate(old_manifest_refs):
        proof = X.read('Manifest_Source/' + str(index), ref)
        mm = X.read('Manifest_model/' + str(index), proof['outputs']['model'])
        raw = X.pin('Manifest_bytes/' + str(index), proof['manifest']).read_bytes()
        need(mm['Source_epoch'] == parent['Source_epoch'] and M.data_assembly(mm, raw).encode() ==
             X.pin('Manifest_data/' + str(index), proof['outputs']['data_assembly']).read_bytes(),
             'Whole retained per-origin Manifest data replay before epoch rebind')
        rebound = {**mm, 'Source_epoch': epoch}
        by_pool[proof['symbols']['pool']] = (rebound, raw)
        manifest_data.append(dict(model=save('manifest-model-' + str(index) + '.json', rebound),
            assembly=save('manifest-data-' + str(index) + '.asm', M.data_assembly(rebound, raw)),
            previous_Source=ref, actual_original_manifest=proof['manifest'], symbols=proof['symbols']))
    updated_archive.pop('embedded_manifest_sources', None)
    updated_archive['namespace_append_manifest_models'] = manifest_data
    archive_text = A.data_assembly(updated_archive, archive_names, updated_archive.get('Source_symbol_overrides'))
    for pool in updated_archive.get('local_manifest_pools', []):
        mm, raw = by_pool[pool]
        data = M.data_assembly(mm, raw)
        archive_text = archive_text.removesuffix('END\n') + '\n' + data.removeprefix('OPTION CASEMAP:NONE\n')
    archive_assembly = save('archive-data.asm', F.wrap_data_directives(archive_text)[0])
    archive_model = save('archive-model.json', updated_archive)
    X.unchanged()
    return save('verification.json', dict(schema='class_archive_hidden_namespace_append_Source_v1', verified=True,
        Source_only=True, parent_family=X.refs['parent_family'], old_namespace=parent['namespace'],
        namespace=X.refs['new_namespace'], Source_epoch=epoch, previous_Source_epoch=parent['Source_epoch'],
        epoch_derivation_SHA256=epoch_digest, type_capacity=new['type_capacity'], name_capacity=len(names),
        new_hidden_ClassID=cid, old_JCLS_prefix_byte_equal=True, new_hidden_lookup_row=[0xffffffff, jcls[cid]['loader'], 4, 0],
        old_named_directory_and_G_maps_byte_equal=True, unchanged_definition_rows=definition['rows'] == updated_definition['rows'],
        coverage=[0, 0, 0], initial_state_seeded=False, inputs=X.refs, inputs_before_after_equal=True,
        outputs=dict(registry_assembly=registry_assembly, registry_tables=witnesses, matcher_book=book_ref,
            definition_model=definition_model, definition_assembly=definition_assembly,
            archive_model=archive_model, archive_assembly=archive_assembly, Manifest_data=manifest_data),
        actual_new_metadata_machine_binding_required=True, ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family-source', type=Path, required=True)
    parser.add_argument('--registry-source', type=Path, required=True)
    parser.add_argument('--namespace', type=Path, required=True)
    parser.add_argument('--record', type=Path, required=True)
    parser.add_argument('--lambda-source', type=Path, required=True)
    parser.add_argument('--jcls-source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    print(json.dumps(prepare(parser.parse_args())), flush=True)
