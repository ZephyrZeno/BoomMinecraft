"""Finite original-Class/constant/default-order initializer Source tests."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('initializer_Source_tests', ROOT / 'scripts/class-initializer-source.py')
S = importlib.util.module_from_spec(spec); spec.loader.exec_module(S)


def run(source_file, receipt):
    source_ref = S.A.artifact(source_file)
    proof, selection = S.validate(source_file)
    text, inverses, roots, primitives = S.render(selection)
    records = {row['class_id']: row for row in selection['records']}
    reused = {row['class_id']: row for row in selection['reused']}
    S.need(all(row['source_state']['initializer'] is None for row in records.values()), 'Only original no-clinit new descriptors')
    S.need(len(roots) == proof['root_span']['count'] and proof['new_Java_IDs'] == 0
           and not proof['namespace_modified'] and not proof['initialized_state_seeded'], 'No ID, namespace or initialized-state grant')
    for row in records.values():
        cid = row['class_id']
        S.need(all(dependency in records or dependency in reused for dependency in row['initialization_dependencies']), 'Closed real initialization capability')
        descriptor = ('boom_class' + str(cid) + ' DWORD 0434C4153h,2,0,0\n')
        S.need(descriptor in text and row['failure_root_symbol'] + ' QWORD ?\n' in text, 'Actual proposed state0 descriptor and strong failure root')
        if row['has_initialization_work']:
            proc, inverse = S.guarded(row['original_procedure'], cid)
            S.need(proc in text and inverse['complete_original_Source_inverse'] and inverse['full_QWORD_pending'], 'Complete original work and boundary inverse')
        else:
            S.need('boom_batch_initialize_' + str(cid) + ' PROC' not in text, 'Truly no-work state has NULL initializer, no empty success procedure')
    state = json.loads(Path(proof['current_state']['path']).read_bytes())
    closure = json.loads((Path(proof['original_selection']) / 'closure.json').read_bytes())
    sources = S.L.Sources(Path(closure['batch']), Path(closure['plan']))
    sample = next(row for row in records.values() if len(row['initialization_dependencies']) >= 2)
    constant = next(row for row in reused.values() if row['constants'])
    rejected = []
    def reject(name, action):
        try: action()
        except (ValueError, KeyError): rejected.append(name)
        else: raise AssertionError('Accepted controlled Source mutation: ' + name)
    base = sample['source_state']
    for name, mutate in (
        ('drop-default-interface-initialization', lambda row: row['dependencies'].pop()),
        ('invent-Java-clinit-in-no-clinit-Class', lambda row: row.update(initializer=dict(method=0, code_sha256='0' * 64))),
        ('mismatched-state-Class-name', lambda row: row.update(name=row['name'] + 'Changed')),
    ):
        bad = copy.deepcopy(base); mutate(bad)
        reject(name, lambda: S.original_state(sources, sources.classes[sample['class_id']], bad))
    bad = copy.deepcopy(constant['source_state']); bad['fields'][0]['constant'] = None
    reject('erase-real-ConstantValue', lambda: S.original_state(sources, sources.classes[constant['class_id']], bad))
    # The observed case is checked by source names as a regression assertion,
    # never as a producer eligibility branch or an injected runtime status.
    lookup = next(row for row in records.values() if row['name'].endswith('/ContextMapLookup'))
    iface = next(row for row in reused.values() if row['source_state']['name'].endswith('/StrLookup'))
    S.need(iface['class_id'] in lookup['initialization_dependencies'] and iface['constants'] and
           iface['constants'][0]['original_constant']['StringUtf16'] == list(map(ord, 'Lookup')),
           'Observed Lookup has real default-interface and original String ConstantValue work')
    output = receipt.resolve(); S.need(output.is_relative_to(ROOT / '.boom') and not output.exists(), 'Fresh ignored test receipt')
    output.parent.mkdir(parents=True, exist_ok=True)
    altered = copy.deepcopy(selection)
    next(row for row in altered['records'] if row['class_id'] == lookup['class_id'])['initialization_dependencies'] = []
    path = output.with_name(output.stem + '-rehashed-selection.json')
    altered_ref = S.A.save(path, altered)
    malicious = copy.deepcopy(proof); malicious['selection'] = altered_ref
    malicious_ref = S.A.save(output.with_name(output.stem + '-rehashed-proof.json'), malicious)
    reject('rehashed-selection-cannot-replace-real-source-dependencies', lambda: S.validate(malicious_ref['path']))
    inputs = [source_ref, S.A.artifact(__file__), *proof['inputs'], proof['selection'], proof['assembly'], proof['Source_inverses'], altered_ref, malicious_ref]
    S.need(all(S.A.artifact(ref['path']) == ref for ref in inputs), 'Source/test inputs before-after equal')
    result = dict(schema='original_no_clinit_initializer_Source_tests_v1', verified=True, source_verification=source_ref,
        inputs=inputs, inputs_before_after_equal=True, original_Class_static_constants_and_default_postorder_replayed=True,
        actual_current_COFF_and_SourceV_owner_replayed=True, whole_descriptor_storage_ASM_and_Source_inverse_equal=True,
        classes=len(records), reused=len(reused), root_cells=len(roots), rejected=rejected, rejected_count=len(rejected),
        actual_descriptor_map_rebinding_root_registration_and_runtime_tests=False,
        ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False)
    ref = S.A.save(output, result)
    print(json.dumps(dict(verified=True, receipt=ref, classes=len(records), rejected=len(rejected))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path, required=True)
    parser.add_argument('--receipt', type=Path, required=True)
    args = parser.parse_args(); run(args.source_verification, args.receipt)
