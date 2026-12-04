"""Check real Lambda reflection slots, host nests and whole Source preservation."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def run(args):
    api = load('normal_batch_member_test_api', ROOT / 'scripts/normal-lambda-batch-members-source.py')
    inputs = {}

    def checked(ref):
        assert artifact(ref['path']) == ref
        inputs[ref['path'].casefold()] = ref
        return Path(ref['path'])

    def read(ref):
        return json.loads(checked(ref).read_bytes())

    proof = read(artifact(args.source))
    namespace = read(proof['namespace'])
    records = namespace['new_normal_additions']
    expected = read(proof['model'])
    nest = read(proof['nestmate_proof'])
    roles = {'NMTH': 'normal-Methods-capacity', 'MHRM': 'mhn-method-pool-and-original-services',
             'MHCT': 'mhn-call-target-directory'}
    plans = {u['role']: u for u in proof['units']}
    sources = {kind: checked(plans[role]['original_assembly']).read_text(encoding='utf8')
               for kind, role in roles.items()}
    for r in records:
        checked(r['class_file'])
    for module in (api, api.M, api.V, api.R, api.F):
        checked(artifact(module.__file__))
    checked(artifact(__file__))
    types = proof['original_descriptor_types']
    before = copy.deepcopy(records)
    model = api.model(records, namespace, sources, types, nest)
    assert model == expected and records == before
    assert len(model['members']) == 51 and len(model['NMTH_rows']) == len(model['MHCT_rows']) == 34
    assert all(row['slot'] in (1, 2) for row in model['NMTH_rows'])
    assert [r['UID'] for r in model['MHCT_rows']] == [m['id'] for r in records for m in r['methods'][1:]]
    assert all(row['ClassRows64'][4] == fact['original_host_ClassRows64'][4]
               for row, fact in zip(model['ClassRows64'], model['nest_facts']))
    rendered, inverses = api.M.append_assemblies(model, sources)
    for kind, role in roles.items():
        assert rendered[kind].encode() == checked(plans[role]['assembly']).read_bytes()
        assert inverses[kind]['complete_source_inverse_equal']
    rejected = []

    def reject(name, **overrides):
        values = dict(records=records, namespace=namespace, sources=sources, type_ids=types, nestmate_proof=nest)
        values.update(overrides)
        try:
            api.model(**values)
        except ValueError:
            rejected.append(name)
            return
        raise AssertionError('Unexpected acceptance: ' + name)

    reject('missing_nestmate_proof', nestmate_proof={})
    reject('weak_instead_of_original_strong', nestmate_proof=dict(nest, STRONG=False))
    reject('missing_original_factory_digest', nestmate_proof=dict(nest, original_factory_Class_SHA256=''))
    reject('non_hex_factory_identity', nestmate_proof=dict(nest, original_factory_Class_SHA256='z' * 64))
    bad = copy.deepcopy(records); bad[0]['contract']['captures'] = ['Ljava/lang/Object;']
    reject('captured_Class_outside_zero_capture_scope', records=bad)
    bad = copy.deepcopy(records); bad[-1]['type_id'] += 1
    reject('noncontiguous_Class_identity', records=bad)
    bad = copy.deepcopy(records); bad[-1]['methods'][-1]['id'] += 1
    reject('noncontiguous_method_identity', records=bad)
    reject('stale_member_frontier', namespace=dict(namespace, old_method_capacity=namespace['old_method_capacity']-1))
    reject('missing_descriptor_binding', type_ids={k:v for k,v in types.items() if k != 'Ljava/lang/Object;'})
    bad = copy.deepcopy(records); bad[-1]['methods'][-1]['code_sha256'] = '0' * 64
    reject('changed_generated_Code_identity', records=bad)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    for ref in inputs.values():
        assert artifact(ref['path']) == ref
    receipt = dict(verified=True, original_source=artifact(args.source), passed=[
        'all_51_real_declarations_and_34_reflection_targets', 'constructors_keep_real_slots_and_separate_provider',
        'effective_nests_come_from_actual_lookup_hosts', 'whole_Source_and_old_PROCs_replay', 'input_records_immutable'],
        rejected=rejected, inputs=list(inputs.values()), inputs_before_after_equal=True,
        Native_or_JVM_executed=False, full_game_ready=False)
    (out / 'verification.json').write_text(json.dumps(receipt, indent=2), encoding='utf8')
    print(json.dumps(dict(verified=True, passed=len(receipt['passed']), rejected=len(rejected))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
