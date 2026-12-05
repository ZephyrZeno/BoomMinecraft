"""Replay original static Lambda contracts, generated Code and root ownership."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def run(args):
    api = load('static_batch_test_API', ROOT / 'scripts/normal-lambda-static-batch-source.py')
    independent = load('static_batch_test_independent_Class', ROOT / 'scripts/verify-normal-lambda-shared-cp-source.py')
    inputs = {}

    def pin(path):
        row = artifact(path)
        inputs[row['path'].casefold()] = row
        return Path(row['path'])

    def read(ref):
        assert artifact(ref['path']) == ref
        return json.loads(pin(ref['path']).read_bytes())

    for path in (__file__, api.__file__, independent.__file__, api.C.__file__, api.RECORD.__file__, api.ASM.__file__):
        pin(path)
    proof = json.loads(pin(args.source).read_bytes())
    namespace, prior = read(proof['namespace']), read(proof['old_namespace'])
    prefix = read(namespace['base_prefix'])
    original_proof = read(proof['original_Code_projection'])
    selection = read(original_proof['new_source'])
    records = namespace['new_normal_additions']
    paths = {record['type_id']: Path(record['class_file']['path']) for record in records}
    rejected, passed = [], []

    def reject(name, operation):
        try:
            operation()
        except ValueError:
            rejected.append(name)
            return
        raise ValueError('Unexpected acceptance: ' + name)

    with api.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = api.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        hosts = {record['contract']['host']['class_id'] for record in records}
        index = api.C.S.checked(sources.summary['class_literals']['index'])
        pin(index)
        with zipfile.ZipFile(index) as archive:
            mirrors = {row['type_id']: row for line in archive.open('types.jsonl') if (row := json.loads(line))['type_id'] in hosts}
        requests = [tuple(row) for row in proof['requests']]
        snapshot = copy.deepcopy(prior)
        proposal = api.propose(sources, prior, selection, requests, mirrors, lambda cid, plan: paths[cid])
        assert proposal['records'] == records and prior == snapshot
        assert proposal['proposed_capacities'] == proof['proposed_capacities']
        assert len(records) == len(requests) and sum(len(record['methods']) for record in records) == 3 * len(requests)
        passed.append('all_original_sites_targets_Class_records_and_immutable_namespace')
        for record in records:
            raw = pin(record['class_file']['path']).read_bytes()
            assert proposal['class_bytes'][record['type_id']] == raw
            independent.semantics(raw, record['contract'], record)
        passed.append('all_generated_methods_independently_decode_to_original_targets')
        symbol = proof['root_storage_plan']['spans'][0]['symbol']
        rendered = api.render(records, sources, symbol)
        assert rendered['code'].encode() == pin(args.compiled_code).read_bytes()
        assert rendered['failure_storage'].encode() == pin(args.compiled_roots).read_bytes()
        assert rendered['new_persistent_root_spans'] == 1 and rendered['new_persistent_root_cells'] == len(records)
        passed.append('whole_compiled_Code_and_separate_root_bank_Source')
        reverse = api.propose(sources, prior, selection, list(reversed(requests)), mirrors, lambda cid, plan: paths[cid])
        assert reverse['records'] == records and reverse['class_bytes'] == proposal['class_bytes']
        passed.append('request_order_is_deterministic')
        missing_body = copy.deepcopy(selection)
        implementation = records[0]['contract']['implementation_member']['method']
        del missing_body['selected_function_sha256']['boom_m' + str(implementation) + '_body']
        reject('missing_original_implementation_body', lambda: api.propose(sources, prior, missing_body, requests, mirrors, lambda cid, plan: paths[cid]))
        reject('duplicate_original_CP', lambda: api.propose(sources, prior, selection, requests + requests[:1], mirrors, lambda cid, plan: paths[cid]))
        changed = dict(prior, type_capacity=True)
        reject('bool_type_identity', lambda: api.propose(sources, changed, selection, requests, mirrors, lambda cid, plan: paths[cid]))
        changed_mirrors = copy.deepcopy(mirrors)
        changed_mirrors[next(iter(hosts))]['module'] += 1
        reject('wrong_original_module_mirror', lambda: api.propose(sources, prior, selection, requests, changed_mirrors, lambda cid, plan: paths[cid]))
        changed = copy.deepcopy(prior)
        changed['all_normal_additions'] = changed.get('all_normal_additions', []) + records[:1]
        reject('existing_factory_identity', lambda: api.propose(sources, changed, selection, requests, mirrors, lambda cid, plan: paths[cid]))
        reject('root_symbol_injection', lambda: api.render(records, sources, 'boom_roots\nEND'))
        changed = copy.deepcopy(records) + [copy.deepcopy(records[0])]
        reject('duplicate_Class_identity', lambda: api.render(changed, sources, symbol))
        changed = copy.deepcopy(records)
        changed[0]['contract']['rule'] = 'unqualified-rule'
        reject('wrong_generator_rule', lambda: api.render(changed, sources, symbol))
        passed.append('original_selection_identity_module_and_storage_rejections')
    for row in inputs.values():
        assert artifact(row['path']) == row
    return dict(verified=True, passed_groups=passed, group_count=len(passed), rejected=rejected,
                rejected_count=len(rejected), original_sites=len(records), generated_methods=3 * len(records),
                inputs=list(inputs.values()), inputs_before_after_equal=True,
                Native_or_JVM_executed=False, full_game_ready=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'compiled-code', 'compiled-roots', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    result = run(args)
    args.output.mkdir(parents=True)
    path = args.output / 'verification.json'
    with path.open('x', encoding='utf8', newline='\n') as stream:
        json.dump(result, stream, indent=2)
    print(json.dumps(artifact(path)), flush=True)
