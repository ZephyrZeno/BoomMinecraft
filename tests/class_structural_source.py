"""Class loading preserves unresolved signatures without admitting their Code."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def module(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def run(args):
    S = module('structural_test_API', ROOT/'scripts/class-structural-source.py')
    A = S.D.module('structural_test_inputs', ROOT/'scripts/class-shared-archive-source.py')
    P = S.D.module('structural_test_original_Class', ROOT/'scripts/verify-translation-ir.py')
    proof = json.loads(args.source_verification.read_bytes())
    records = json.loads(Path(proof['outputs']['selection']['path']).read_bytes())
    with Path(proof['inputs']['catalogue']['path']).open(encoding='utf8') as stream:
        classes = {row['id']: row for row in map(json.loads, stream)}
    with zipfile.ZipFile(proof['inputs']['original_JAR']['path']) as archive:
        raw = {cid: archive.read(row['origin']['jar_entry']) for cid, row in classes.items()
            if row['origin']['source_id'] == proof['origin_source_id'] and row['origin']['loader'] == 'vanilla-application'}
    context = dict(namespace=proof['namespace'], epoch=proof['Source_epoch'], closure=proof['original_selection'],
        sourcev=proof['original_SourceV'], origin=proof['origin_source_id'], classes=classes, raw=raw)
    _, actual = S.validate(args.source_verification, **context)
    cases = ['complete_actual_original_and_current_metadata_projection']
    S.need(not proof['executable_Code_admitted'] and not proof['native_implementations_admitted']
        and not proof['constructors_or_initializers_executed'], 'Loading does not grant execution')
    csv, parent = actual[51384], actual[51370]
    S.need(csv['original_class_state']['initializer'] is None and parent['original_class_state']['initializer'] is None,
        'These original Classes have no clinit to execute during initialization')
    S.need(all(not row['executable_methods_admitted'] and not row['constructor_reflection_metadata_admitted']
        for row in actual.values()), 'No method/constructor execution capability is forged')
    getter = next(method for method in parent['methods'] if method['name'] == 'getFormat')
    S.need(getter['Code_present'] and getter['return_type'] is None and getter['NMTH_backend'] == 0
        and getter['NMTH_Source'].splitlines()[2].strip() == 'DWORD 0,1',
        'Original getter with missing signature type remains a definition, unavailable reflection and no Code admission')
    S.need(len(parent['original_fields']) > len(parent['original_class_state']['fields'])
        and any(field['name'] == 'format' and field['descriptor'] == 'Lorg/apache/commons/csv/CSVFormat;'
            for field in parent['original_fields']), 'Instance fields remain distinct from static ConstantValue preparation')
    S.need(any(method['name'] == '<init>' and method['NMTH_record'] is None for method in csv['methods']),
        'Constructors retain original UID declarations without inventing normal-method rows')
    cases += ['original_optional_signature_does_not_block_loading', 'static_and_instance_inventory_and_constructor_view']
    def reject(name, action):
        try:
            action()
        except ValueError:
            cases.append(name)
        else:
            raise AssertionError('Accepted invalid source: '+name)
    compiler = dict(class_id=51384, name=csv['name'], source_sha256=csv['original_Class_SHA256'],
        methods=[method['compiler'] for method in csv['methods']])
    reject('strict_abstract_profile_still_rejects_original_Code',
        lambda: S.D.declaration_inventory(classes[51384], raw[51384], compiler, P))
    reject('structural_proof_is_not_abstract_declaration_admission',
        lambda: S.D.validate(args.source_verification, **context))
    reject('wrong_epoch_rejected', lambda: S.validate(args.source_verification, **{**context, 'epoch': proof['Source_epoch'] ^ 1}))
    with tempfile.TemporaryDirectory(prefix='structural-source-', dir=ROOT/'.boom') as folder:
        folder = Path(folder)
        changed = copy.deepcopy(records)
        changed['records'][0]['executable_methods_admitted'] = True
        selected = A.save(folder/'selection.json', changed)
        altered = copy.deepcopy(proof)
        altered['outputs']['selection'] = selected
        receipt = A.save(folder/'proof.json', altered)
        reject('changed_execution_capability_with_recomputed_digest_rejected',
            lambda: S.validate(receipt['path'], **context))
    F = module('structural_test_family', ROOT/'scripts/class-archive-family-source.py')
    family, definition, archive = F.validate(args.family_verification)
    ids = {row['class_id'] for row in definition['rows']}
    S.need({51370, 51384} <= ids and family['coverage'] == [0, 0, 0] and not family['state_seeded'],
        'Both original definitions admitted without seeded state')
    S.need(all(set(row['dependencies']) <= ids for row in definition['rows']), 'All real hierarchy dependencies provided')
    code = archive['AOT_Java_Code']
    S.need(code['unadmitted_original_Code'] and not code['complete_finite_original_Code_current_linked']
        and all('entry' in method and 'body' in method for method in code['methods'].values()),
        'Original execution qualifications remain explicit; no loaded definition fabricates an executable method')
    cases.append('family_complete_two_data_TU_replay_and_separate_Code_capabilities')
    return A.save(args.receipt, dict(schema='class_structural_source_tests_v1', verified=True, cases=cases,
        case_count=len(cases), Source_verification=A.artifact(args.source_verification),
        family_verification=A.artifact(args.family_verification), API=A.artifact(S.__file__),
        shared_API=A.artifact(S.D.__file__), test_API=A.artifact(__file__),
        ML_LINK_Native_JVM_executed=False, full_game_ready=False))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-verification', type=Path, required=True)
    p.add_argument('--family-verification', type=Path, required=True)
    p.add_argument('--receipt', type=Path, required=True)
    print(json.dumps(run(p.parse_args())), flush=True)
