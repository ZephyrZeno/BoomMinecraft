"""Source replay/rejection tests for the trusted bootstrap interface profile.

All namespace, epoch, Class IDs and original paths come from the supplied proof.
No assembler, runtime DLL, JVM, Java constructor or game is executed.
"""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def need(value, message):
    if not value:
        raise AssertionError(message)


def family_check(A, path, bootstrap_proof, records, namespace):
    F = load('bootstrap_interface_family_test', ROOT / 'scripts/class-archive-family-source.py')
    proof, definition, archive = F.validate(path)
    source_ref = A.artifact(bootstrap_proof)
    need(proof['namespace'] == namespace and proof['coverage'] == [0, 0, 0]
         and proof['new_Java_IDs'] == 0 and not proof['state_seeded'], 'Unchanged family namespace and zero initial state')
    need(proof['selection']['bootstrap_interface_Source'] == source_ref
         and archive['bootstrap_interface_Source'] == source_ref, 'Family binds the exact bootstrap Source supplement')
    need(archive['Source_symbol_overrides'] == {'bootstrap': 'boom_class_define_bootstrap_named'},
         'Archive uses the trusted named bootstrap dispatcher')
    index = {row['class_id']: row for row in definition['rows']}
    selected = {cid for cid, row in index.items() if row['defining_loader'] == 0 and row['policy'] == 2}
    need(selected and selected <= records.keys(), 'Nonempty family bootstrap subset is individually Source-qualified')
    object_cid = definition['bootstrap_root_ClassID']
    need(index[object_cid]['policy'] == 0 and index[object_cid]['defining_loader'] == 0,
         'Existing independent Object VM entry remains distinct')
    dproof = json.loads(Path(proof['definition_Source']['path']).read_bytes())
    mproof = json.loads(Path(proof['matcher_Source']['path']).read_bytes())
    book = json.loads(Path(mproof['book']['path']).read_bytes())
    need(dproof['all_definition_and_Core_state_initial_zero']
         and not book['original_classes_defined'] and book['coverage'] == [0, 0, 0], 'Book and definition data do not seed loaded state')
    bycid = {row['class_id']: row for row in book['classes']}
    for cid in selected:
        row, original = index[cid], records[cid]
        need(row['module'] == 0 and row['parent'] == 0xffffffff and row['original_interface']
             and row['policy'] == 2 and not row['definition_state_initialized']
             and row['bootstrap_dependency_requires_actual_VM_definition'], 'Exact trusted bootstrap interface definition row')
        need(row['dependencies'] == original['dependencies']
             and row['dependencies'] == [object_cid] + original['direct_superinterfaces']
             and set(row['dependencies']) <= index.keys(), 'Original Object and direct-superinterface dependency closure')
        need(row['name_id'] == original['name_id'] and row['original_Class_SHA256'] == original['original_Class_SHA256']
             and bycid[cid]['loader'] == 0 and bycid[cid]['original_sha256'] == original['original_Class_SHA256'],
             'Matcher Book preserves original bootstrap bytes/name identity')
    return dict(name='family_bootstrap_policy_dependency_Book_and_dispatcher', passed=True,
        bootstrap_interfaces_selected=len(selected), whole_two_data_TU_replay=True,
        family_verification=A.artifact(path), dispatcher='boom_class_define_bootstrap_named')


def run(args):
    A = load('bootstrap_interface_test_refs', ROOT / 'scripts/class-shared-archive-source.py')
    proof = json.loads(args.source_verification.read_bytes())
    source_api = proof['inputs']['Source_API']
    need(A.artifact(source_api['path']) == source_api, 'Exact frozen bootstrap Source API')
    B = load('bootstrap_interface_source_under_test', source_api['path'])
    kwargs = dict(namespace=proof['namespace'], epoch=proof['Source_epoch'], actual_parent=proof['actual_parent'])
    verified, records = B.validate(args.source_verification, **kwargs)
    selection = json.loads(Path(proof['outputs']['selection']['path']).read_bytes())
    object_cid = selection['bootstrap_Object']
    need(records and sorted(records) == proof['selected_ClassIDs'], 'Complete finite selected interface inventory')
    for record in records.values():
        need(not record['original_fields'] and not record['Code_methods'] and not record['native_methods']
             and record['clinit'] is None and not record['backend_emitted'], 'No field/Code/native/initializer/backend admitted')
        need(record['defining_loader'] == record['module_id'] == 0
             and record['JCLS_reflection_parent'] == 0xffffffff
             and record['dependencies'] == [object_cid] + record['direct_superinterfaces']
             and set(record['direct_superinterfaces']) <= records.keys(), 'Actual bootstrap domain and closed VM dependencies')
        need(all(method['access'] & 0x400 and not method['access'] & 0x108
             and not method['Code_present'] and method['NMTH_backend'] == 0 for method in record['methods']),
             'Every original declaration is abstract/nonstatic/nonnative with backend0')
    cases = [dict(name='actual_complete_Source_replay', passed=True, rows=len(records),
        abstract_declarations=verified['abstract_declarations'])]
    def reject(name, action):
        try:
            action()
        except ValueError as error:
            cases.append(dict(name=name, rejected=True, reason=str(error)))
        else:
            raise AssertionError('Invalid bootstrap Source was accepted: ' + name)
    reject('wrong_epoch', lambda: B.validate(args.source_verification, **{**kwargs, 'epoch': kwargs['epoch'] ^ 1}))
    wrong_parent = copy.deepcopy(kwargs['actual_parent'])
    wrong_parent['digest']['sha256'] = '0' * 64
    reject('wrong_actual_parent', lambda: B.validate(args.source_verification, **{**kwargs, 'actual_parent': wrong_parent}))
    with tempfile.TemporaryDirectory(prefix='bootstrap-interface-Source-test-', dir=ROOT / '.boom') as temporary:
        output = Path(temporary)
        bad = copy.deepcopy(selection)
        bad['rows'][0]['TYPE']['kind'] = 1
        bad_selection = A.save(output / 'changed-row.json', bad)
        bad_proof = copy.deepcopy(proof)
        bad_proof['outputs']['selection'] = bad_selection
        bad_ref = A.save(output / 'changed-row-proof.json', bad_proof)
        reject('mutated_row_recomputed_digest', lambda: B.validate(bad_ref['path'], **kwargs))
        bad = copy.deepcopy(selection)
        raw = bytearray(Path(bad['rows'][0]['original_Class']['path']).read_bytes())
        raw[-1] ^= 1
        bad_raw = A.save(output / 'changed-Class.class', bytes(raw))
        bad['rows'][0]['original_Class'] = bad_raw
        bad_selection = A.save(output / 'changed-Class-row.json', bad)
        bad_proof = copy.deepcopy(proof)
        bad_proof['outputs']['selection'] = bad_selection
        bad_ref = A.save(output / 'changed-Class-proof.json', bad_proof)
        reject('mutated_original_Class_recomputed_digests', lambda: B.validate(bad_ref['path'], **kwargs))
    if args.family_verification:
        cases.append(family_check(A, args.family_verification, args.source_verification, records, proof['namespace']))
    result = dict(schema='java_base_fieldless_abstract_interface_Source_tests_v1', verified=True, Source_only=True,
        Source_verification=A.artifact(args.source_verification), Source_API=source_api,
        test_API=A.artifact(__file__), cases=cases, case_count=len(cases),
        current_live_Core_entries_claimed_empty=False, ML_LINK_Native_JVM_GPU_Git_executed=False, full_game_ready=False)
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    return A.save(args.receipt, result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path, required=True)
    parser.add_argument('--family-verification', type=Path)
    parser.add_argument('--receipt', type=Path, required=True)
    print(json.dumps(run(parser.parse_args())), flush=True)
