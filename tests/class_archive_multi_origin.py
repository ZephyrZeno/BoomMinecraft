"""Finite Source regressions for retained classes and per-JAR archive identity.

Replays the family producer's complete two data TUs. This does not build or run
the archive engine, define a class, or grant execution to unadmitted Java Code.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('multi_origin_family_Source', ROOT / 'scripts/class-archive-family-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
A = F.module('multi_origin_archive_Source', ROOT / 'scripts/class-shared-archive-source.py')


def bycid(rows):
    result = {row['class_id']: row for row in rows}
    F.need(len(result) == len(rows), 'Unique ClassID rows')
    return result


def unchanged_rows(old, new, changing):
    current = bycid(new)
    for row in old:
        F.need(row['class_id'] in current and {k: v for k, v in row.items() if k not in changing} ==
               {k: v for k, v in current[row['class_id']].items() if k not in changing},
               'Every retained row keeps all identity/semantic fields')


def audit(dm, am, book, old_dm, old_am, old_book, factory, manifests, bootstrap, code_inventory):
    """Model checks complementary to byte-for-byte data-assembly replay."""
    unchanged_rows(old_dm['rows'], dm['rows'], {'dependency_first', 'matcher_index'})
    unchanged_rows(old_am['rows'], am['rows'], {'dependency_first', 'matcher_index', 'definition_index',
                                              'name_offset', 'package_offset', 'byte_offset'})
    unchanged_rows(old_book['classes'], book['classes'], {'offset'})
    for key in ('Source_epoch', 'type_capacity', 'name_capacity', 'loader_count', 'bootstrap_root_ClassID',
                'bootstrap_root_profile', 'native', 'original_addClass_UID', 'original_addClass_entry',
                'loader_module_binding_Source', 'StatePool_initial_zero', 'coverage', 'new_Java_IDs', 'new_oop_roots'):
        F.need(dm[key] == old_dm[key], 'Retained definition generation/state/entry profile: ' + key)
    F.need(dm['coverage'] == am['coverage'] == book['coverage'] == [0, 0, 0] and
           dm['StatePool_initial_zero'] and not book['original_classes_defined'] and
           not am['archive_rows_are_loaded_entries'] and not am['class_initialization_requested'],
           'Source qualification cannot seed loaded/initialized state or coverage')
    old_code, code = old_am['AOT_Java_Code'], am['AOT_Java_Code']
    for key in ('methods', 'unadmitted_original_Code'):
        F.need(all(code[key].get(uid) == row for uid, row in old_code[key].items()),
               'Retain every original admitted/unadmitted Code row unchanged')
    F.need(len(code['methods']) == code['count'] and
           not (set(code['methods']) & set(code['unadmitted_original_Code'])) and
           code['complete_finite_original_Code_current_linked'] == (not code['unadmitted_original_Code']),
           'Code counts and incomplete execution qualification are honest')
    new_ids = set(bycid(dm['rows'])) - set(bycid(old_dm['rows']))
    current_inventory = {str(uid): row for key in ('methods', 'unadmitted_original_Code')
                         for uid, row in code[key].items() if row['class_id'] in new_ids}
    F.need(set(current_inventory) == set(code_inventory) and all(
        (current_inventory[uid]['class_id'], current_inventory[uid]['name'], current_inventory[uid]['descriptor']) ==
        (item['class_id'], item['name'], item['descriptor']) for uid, item in code_inventory.items()),
        'Every new original Java Code method is either actually qualified or explicitly unadmitted')
    F.need(am['origins'][:len(old_am['origins'])] == old_am['origins'] and
           [row['index'] for row in am['origins']] == list(range(len(am['origins']))),
           'Retain complete old origins and use actual contiguous origin indices')
    F.need(len({row['source_id'] for row in am['origins']}) == len(am['origins']), 'One entry per immutable original JAR')
    pools = []
    count = factory['domain_count']
    F.need(factory['scratch_cells_per_domain'] == 16 and factory['registered_root_cells'] == count * 17,
           'Actual startup PD bank dimensions')
    for origin in am['origins']:
        domain = origin['PD_domain']
        F.need(0 <= domain < count, 'Existing startup PD domain')
        group = factory['groups'][domain]
        manifest = manifests[origin['source_id']]
        F.need(group['domain_index'] == domain and group['loader'] == 'vanilla-application' and
               origin['source_id'] in group['source_ids'] and origin['loader'] == 2 and origin['flags'] == 1 and
               group['code_source']['archive']['digest']['sha256'] == origin['JAR_SHA256'],
               'Each JAR retains its own actual defining loader, CodeSource and PD')
        F.need((origin['URL_root'], origin['CodeSource_root'], origin['PD_root'], origin['loader_root']) ==
               (domain * 16 + 2, domain * 16 + 4, count * 16 + domain, domain * 16 + 3),
               'Per-origin root indices cannot borrow another JAR PD/URL/CodeSource')
        pool = origin.get('manifest_pool_symbol', A.SYMBOLS['manifest_pool'])
        pools.append(pool)
        F.need(pool == manifest['symbols']['pool'] and origin['manifest_SHA256'] == manifest['manifest']['digest']['sha256'] and
               origin['manifest_bytes'] == manifest['manifest']['digest']['size'] and
               manifest['Source_epoch'] == dm['Source_epoch'] and manifest['root_cells'] == 0 and
               manifest['root_slot_indices'] == [1, 2, 3] and
               manifest['source_archive']['digest']['sha256'] == origin['JAR_SHA256'],
               'Each origin consumes its own complete actual Manifest in the existing registered frame')
    F.need(len(set(pools)) == len(pools) and set(am.get('local_manifest_pools', [])) <= set(pools),
           'Manifest pools are unique; local pools are emitted only for actual origins')
    definitions = bycid(dm['rows'])
    records = bycid(book['classes'])
    indices = {row['class_id']: index for index, row in enumerate(book['classes'])}
    definition_indices = {row['class_id']: index for index, row in enumerate(dm['rows'])}
    F.need(all(set(row['dependencies']) <= set(definitions) for row in dm['rows']), 'Complete qualified hierarchy closure')
    origins = am['origins']
    old_ids = set(bycid(old_dm['rows']))
    new_origins = {records[cid]['source_id'] for cid in new_ids if definitions[cid]['defining_loader'] == 2}
    F.need(len(new_origins) == 1, 'This finite expansion adds exactly one immutable original JAR')
    new_origin = next(iter(new_origins))
    for cid in new_ids:
        F.need(records[cid]['source_id'] == new_origin and all(
            dep in old_ids or records[dep]['source_id'] == new_origin for dep in definitions[cid]['dependencies']),
            'Cross-JAR dependencies must already belong to the retained qualified cohort')
    F.need(len({(row['loader'], row['name_id']) for row in am['rows']}) == len(am['rows']), 'Unique archive loader/name key')
    for row in am['rows']:
        cid = row['class_id']; item = records[cid]; definition = definitions[cid]
        F.need(0 <= row['origin_index'] < len(origins) and origins[row['origin_index']]['source_id'] == item['source_id'] and
               row['loader'] == definition['defining_loader'] == item['loader'] == 2 and
               row['definition_index'] == definition_indices[cid] and row['matcher_index'] == indices[cid] and
               row['byte_offset'] == item['offset'] and row['byte_length'] == item['length'] and
               row['original_Class_SHA256'] == item['original_sha256'] == definition['original_Class_SHA256'] and
               am['dependencies'][row['dependency_first']:row['dependency_first'] + row['dependency_count']] == definition['dependencies'],
               'Exact origin/definition/matcher/raw-Class/dependency joins')
    boot_ids = {cid for cid, row in definitions.items() if row['defining_loader'] == 0} - {dm['bootstrap_root_ClassID']}
    F.need(bootstrap['verified'] and bootstrap['Source_only'] and bootstrap['Source_epoch'] == dm['Source_epoch'] and
           bootstrap['namespace'] == am['namespace'] and bootstrap['actual_parent'] == dm['actual_parent'] and
           not bootstrap['loaded_state_seeded'] and boot_ids <= set(bootstrap['selected_ClassIDs']),
           'Every retained Bootstrap interface has a fresh same-generation explicit Source qualification')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args()
    output = args.receipt.resolve()
    F.need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh immutable project-ignored receipt')
    refs = {}
    def pin(record):
        record = A.artifact(record) if not isinstance(record, dict) else record
        record = dict(path=str(Path(record['path']).resolve()),
                      digest={key: record['digest'][key] for key in ('size', 'sha256')})
        key = str(Path(record['path']).resolve()).casefold()
        if key not in refs:
            F.need(A.artifact(record['path']) == record, 'Changed Source input: ' + record['path'])
            refs[key] = record
        else:
            F.need(refs[key] == record, 'Conflicting Source path alias')
        return Path(record['path'])
    def read(record): return json.loads(pin(record).read_bytes())
    test_ref = A.artifact(__file__)
    pin(test_ref)
    source_ref = A.artifact(args.source_verification)
    proof = read(source_ref)
    for record in proof['inputs'].values(): pin(record)
    F.need(proof['inputs']['family_Source_API'] == A.artifact(F.__file__) and
           proof['inputs']['archive_Source_API'] == A.artifact(A.__file__), 'Exact current Source APIs')
    _, dm, am = F.validate(source_ref)
    d = read(proof['definition_Source']); a = read(proof['archive_Source']); m = read(proof['matcher_Source'])
    for part in (d, a):
        for record in part['outputs'].values(): pin(record)
    book = read(m['book']); blob = pin(book['blob']).read_bytes(); pin(book['rows'])
    old_dm = read(proof['inputs']['old_definition_model']); old_am = read(proof['inputs']['old_archive_model'])
    old_book = read(proof['inputs']['old_matcher_book']); old_blob = pin(old_book['blob']).read_bytes()
    for item in old_book['classes']:
        new = bycid(book['classes'])[item['class_id']]
        F.need(old_blob[item['offset']:item['offset'] + item['length']] == blob[new['offset']:new['offset'] + new['length']],
               'Every retained complete original Class byte remains exact')
    composition = read(proof['inputs']['actual_composition'])
    objects = {str(Path(row['path']).resolve()).casefold(): row for row in composition['actual_linked_objects']}
    for row in am['AOT_Java_Code']['methods'].values():
        for part in ('entry', 'body'):
            pin(row[part]['Source']); pin(row[part]['COFF'])
            F.need(objects.get(str(Path(row[part]['COFF']['path']).resolve()).casefold()) == row[part]['COFF'],
                   'Every retained Code owner remains an actual linked object')
    factory = read(proof['inputs']['PD_factory_model'])
    manifests = {}
    for index, origin in enumerate(am['origins']):
        manifest = read(origin.get('Manifest_Source', proof['inputs']['Manifest_Source']))
        manifests[origin['source_id']] = manifest
        manifest_raw = pin(manifest['manifest']).read_bytes()
        archive = pin(factory['groups'][origin['PD_domain']]['code_source']['archive'])
        with zipfile.ZipFile(archive) as jar:
            F.need(jar.namelist().count('META-INF/MANIFEST.MF') == 1 and jar.read('META-INF/MANIFEST.MF') == manifest_raw,
                   'Each per-origin Manifest is byte-for-byte its own original JAR entry')
    bootstrap = read(proof['inputs']['bootstrap_interface_Source'])
    P = F.module('multi_origin_original_Class', pin(proof['inputs']['original_Class_parser']))
    new_ids = set(bycid(dm['rows'])) - set(bycid(old_dm['rows']))
    catalogue = {}
    with pin(proof['inputs']['original_Class_catalogue']).open(encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            if row['id'] in new_ids: catalogue[row['id']] = row
    inventory = {}
    records = bycid(book['classes'])
    for cid in new_ids:
        item = records[cid]; raw = blob[item['offset']:item['offset'] + item['length']]; cls = P.Source(raw)
        F.need(hashlib.sha256(raw).hexdigest() == item['original_sha256'] and len(cls.methods) == len(catalogue[cid]['method_ids']),
               'Complete new original Class/method inventory')
        for uid, method in zip(catalogue[cid]['method_ids'], cls.methods):
            if cls.code(method) is not None:
                inventory[str(uid)] = dict(class_id=cid, name=method['name'], descriptor=method['descriptor'])
    def check(dmodel=dm, amodel=am, bmodel=bootstrap):
        audit(dmodel, amodel, book, old_dm, old_am, old_book, factory, manifests, bmodel, inventory)
    check()
    negatives = []
    def reject(name, action, authority='independent_artifact_audit'):
        try: action()
        except (ValueError, KeyError) as error:
            negatives.append(dict(case=name, rejected=True, rejection_authority=authority, message=str(error)))
            return
        raise AssertionError('Source negative accepted: ' + name)
    missing = {**dm, 'rows': dm['rows'][1:]}
    reject('retained_Class_omitted', lambda: check(dmodel=missing))
    uid = next(iter(old_am['AOT_Java_Code']['methods']))
    changed = {**am, 'AOT_Java_Code': {**am['AOT_Java_Code'], 'methods': {**am['AOT_Java_Code']['methods'],
               uid: {**am['AOT_Java_Code']['methods'][uid], 'Code_SHA256': '0' * 64}}}}
    reject('retained_Code_changed', lambda: check(amodel=changed))
    missing_code = copy.copy(am['AOT_Java_Code']['unadmitted_original_Code'])
    del missing_code[next(iter(old_am['AOT_Java_Code']['unadmitted_original_Code']))]
    reject('old_unadmitted_Code_forgotten', lambda: check(amodel={**am, 'AOT_Java_Code': {**am['AOT_Java_Code'], 'unadmitted_original_Code': missing_code}}))
    new_index = len(old_am['origins'])
    for label, changes in [('wrong_JAR_PD', {'PD_domain': old_am['origins'][0]['PD_domain']}),
                           ('borrow_old_Manifest', {'manifest_pool_symbol': A.SYMBOLS['manifest_pool']}),
                           ('duplicate_origin_index', {'index': 0}), ('wrong_PD_return_root', {'PD_root': 0})]:
        origins = [dict(row) for row in am['origins']]; origins[new_index].update(changes)
        reject(label, lambda origins=origins: check(amodel={**am, 'origins': origins}))
    rows = [dict(row) for row in am['rows']]
    next(row for row in rows if row['class_id'] in new_ids)['origin_index'] = 0
    reject('new_Class_borrows_old_JAR', lambda: check(amodel={**am, 'rows': rows}))
    drows = [dict(row) for row in dm['rows']]
    row = next(row for row in drows if row['class_id'] in new_ids)
    row['dependencies'] = [*row['dependencies'], 0xffffffff]
    reject('unqualified_cross_JAR_dependency', lambda: check(dmodel={**dm, 'rows': drows}))
    reject('Bootstrap_epoch_mismatch', lambda: check(bmodel={**bootstrap, 'Source_epoch': bootstrap['Source_epoch'] ^ 1}))
    # Re-run the actual selector with its real catalogue/TypeRows, changing only
    # one new caller's dependency to an unretained named class from another JAR.
    H = F.module('multi_origin_original_hierarchy', pin(proof['inputs']['original_hierarchy_API']))
    all_classes = {}
    with pin(proof['inputs']['original_Class_catalogue']).open(encoding='utf-8') as stream:
        all_classes = {row['id']: row for row in map(json.loads, stream)}
    lookup, _, _, _ = H.source_model(list(all_classes.values()))
    type_rows = pin(proof['inputs']['current_TypeRows']).read_bytes()
    base = proof['selection']['base_ClassID']; origin = all_classes[base]['origin']['source_id']
    other = next(row for cid, row in all_classes.items() if cid not in records and
                 row['origin']['loader'] == 'vanilla-application' and row['origin']['source_id'] != origin and
                 not row.get('parse_error') and not row['origin'].get('generated') and
                 struct.unpack_from('<4I', type_rows, cid * 16)[1:] == (2, 1, 0) and
                 lookup('vanilla-application', row['name']) == cid)
    altered = {**all_classes, base: {**all_classes[base], 'superclass': other['name']}}
    reject('selector_rejects_unretained_foreign_JAR', lambda: F.select_family(altered, base, dm['bootstrap_root_ClassID'],
           type_rows, lookup, all_in_origin=True, eligibility={cid: None for cid in new_ids},
           bootstrap_interfaces={cid: {} for cid in bootstrap['selected_ClassIDs']}, retained_classes=set(bycid(old_dm['rows']))),
           authority='family_selector_select_family')
    for record in refs.values(): F.need(A.artifact(record['path']) == record, 'Source input changed during tests')
    original_paths = {str(Path(row['path']).resolve()).casefold() for row in proof['inputs'].values()}
    result = dict(schema='class_archive_multi_origin_Source_tests_v1', verified=True, Source_only=True,
        source_verification=source_ref, test=test_ref, groups_passed=5, negatives=negatives,
        negatives_rejected=len(negatives), whole_two_data_TUs_replayed=True,
        groups=['bounded_two_TU_replay', 'retained_Class_Code_bytes_and_actual_owner_refs',
                'per_origin_Manifest_CodeSource_PD_roots_and_Bootstrap',
                'new_Class_Code_inventory_without_execution_admission', 'finite_semantic_audit_and_selector_negatives'],
        F_validate_scope='Bounded two-data-TU replay and frozen input pins; not a complete producer reprojection or a semantic forged-model rejection API.',
        negative_scope='Ten copied-model negatives exercise this independent artifact audit(); one real-catalogue foreign-JAR dependency exercises F.select_family directly. No claim that F.validate rejects self-rehashed forged models.',
        retained_definition_rows=len(old_dm['rows']), retained_Code=len(old_am['AOT_Java_Code']['methods']),
        definitions=len(dm['rows']), application_rows=len(am['rows']), origins=len(am['origins']),
        new_classes=len(new_ids), new_Java_Code=len(inventory),
        unadmitted_Code=len(am['AOT_Java_Code']['unadmitted_original_Code']),
        tracked_unique_inputs=len(refs), inputs_before_after_equal=True,
        additional_inputs=[row for key, row in sorted(refs.items()) if key not in original_paths],
        scope='Finite Source model/old-byte/Code-owner/origin/Manifest/root/Bootstrap checks. No new class definition or Code execution admission.',
        ML_LINK_Native_JVM_GPU_Git_executed=False, runtime_acquisition_executed=False, full_game_ready=False)
    output.parent.mkdir(parents=True, exist_ok=True)
    saved = A.save(output, result)
    print(json.dumps(dict(verified=True, groups=5, negatives=len(negatives), receipt=saved)), flush=True)


if __name__ == '__main__': main()
