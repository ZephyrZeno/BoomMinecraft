"""Pure capacity planning and exact-frontier capture-admission fixtures."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('int_prepare_test_API', ROOT / 'scripts/generated-reference-int-prepare.py')
BASE = load('int_prepare_test_existing', ROOT / 'tests/generated_reference_void_prepare.py')
_run, SUITE_SOURCE_INVERSE = M.F.H.project(BASE.run, [], dict(M=M, __file__=__file__))


def run(output):
    _run(output)

    def ref(name):
        return dict(path=name + '.json', digest=dict(size=100, sha256='a' * 64))

    parent, pe, cf, raw_ref, normalized_ref, proof_ref = map(ref, ['parent', 'PE', 'class', 'raw', 'normalized', 'proof'])
    context = dict(actual_parent_ref=parent, current_PE=pe)
    raw = dict(classfile=cf, initialize=1, definition_flags=10, Context_kind_not_claimed_clean=True)
    normalized = dict(raw, available=True, complete_original_arguments_observed=True, parent_build=parent,
                      actual_observation=raw_ref, actual_observation_proof=proof_ref)
    proof = dict(verified=True, actual_build=parent, actual_PE=pe, result=raw_ref)
    frontier = dict(verified=True, actual_build=parent, actual_PE=pe, requested_Classfile=cf,
                    actual_request=raw_ref, inputs=[raw_ref, normalized_ref, proof_ref])
    data = {ref_['path']: value for ref_, value in [(raw_ref, raw), (normalized_ref, normalized), (proof_ref, proof)]}

    class FixtureIO:
        def __init__(self, values):
            self.values = values

        def read(self, reference):
            return copy.deepcopy(self.values[reference['path']])

    assert M.captured_request(FixtureIO(data), context, frontier) == normalized
    rejected = []

    def reject(label, mutate_data=None, mutate_frontier=None):
        values, boundary = copy.deepcopy(data), copy.deepcopy(frontier)
        if mutate_data:
            mutate_data(values)
        if mutate_frontier:
            mutate_frontier(boundary)
        try:
            M.captured_request(FixtureIO(values), context, boundary)
        except ValueError:
            rejected.append(label)
            return
        raise AssertionError('Accepted invalid captured request: ' + label)

    reject('foreign actual parent', mutate_frontier=lambda value: value.update(actual_build=pe))
    reject('foreign actual PE', mutate_frontier=lambda value: value.update(actual_PE=parent))
    reject('unverified frontier', mutate_frontier=lambda value: value.update(verified=False))
    reject('missing complete observation', mutate_data=lambda values: values[normalized_ref['path']].update(available=False))
    reject('duplicate complete observation', mutate_frontier=lambda value: value['inputs'].append(normalized_ref))
    reject('normalized Classfile changed', mutate_data=lambda values: values[normalized_ref['path']].update(classfile=pe))
    reject('raw observation changed', mutate_data=lambda values: values[raw_ref['path']].update(definition_flags=7))
    reject('observer proof unverified', mutate_data=lambda values: values[proof_ref['path']].update(verified=False))
    reject('observer proof wrong request', mutate_data=lambda values: values[proof_ref['path']].update(result=pe))
    reject('observer proof wrong image', mutate_data=lambda values: values[proof_ref['path']].update(actual_build=pe))
    target = output / 'verification.json'
    receipt = json.loads(target.read_bytes())
    receipt.update(captured_request_exactly_retains_raw_fields=True, captured_request_rejections=rejected,
                   preparation_suite_Source_inverse=SUITE_SOURCE_INVERSE)
    receipt['inputs'].append(M.F.A.artifact(BASE.__file__))
    for pin in receipt['inputs']:
        M.F.A.checked(pin)
    target.write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, frontier_rejections=len(rejected), receipt=M.F.A.artifact(target))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args().output)
