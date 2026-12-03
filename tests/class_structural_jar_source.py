"""Original-lock-bound per-JAR structural Source tests; no runtime execution."""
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


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def run(args):
    S = module('structural_original_JAR_test', ROOT / 'scripts/class-structural-source.py')
    A = S.D.module('structural_original_JAR_refs', ROOT / 'scripts/class-shared-archive-source.py')
    proof = json.loads(args.source_verification.read_bytes())
    selection = json.loads(Path(proof['outputs']['selection']['path']).read_bytes())
    with Path(proof['inputs']['catalogue']['path']).open(encoding='utf8') as stream:
        classes = {row['id']: row for row in map(json.loads, stream)}
    with zipfile.ZipFile(proof['inputs']['original_JAR']['path']) as jar:
        raw = {cid: jar.read(row['origin']['jar_entry']) for cid, row in classes.items()
            if row['origin']['source_id'] == proof['origin_source_id'] and row['origin']['loader'] == 'vanilla-application'}
        manifest = jar.read('META-INF/MANIFEST.MF') if 'META-INF/MANIFEST.MF' in jar.namelist() else None
    context = dict(namespace=proof['namespace'], epoch=proof['Source_epoch'], closure=proof['original_selection'],
        sourcev=proof['original_SourceV'], origin=proof['origin_source_id'], classes=classes, raw=raw)
    verified, records = S.validate(args.source_verification, **context)
    binding = selection['original_origin_binding']
    S.need(records and binding['source_id'] == proof['origin_source_id'] and not binding['dependency_loading_claimed'],
        'Complete one-origin selection with no dependent loaded-state assertion')
    S.need(all(not row['executable_methods_admitted'] and not row['linked_or_verified_state_seeded']
        and not row['instance_allocation_admitted'] and row['source_PD_domain_index'] == binding['source_PD_domain_index']
        and row['original_packed_layout']['source_sha256'] == row['original_Class_SHA256'] for row in records.values()),
        'Layout/PD facts preserve independent execution and allocation admission')
    S.need((binding['original_Manifest'] is None and manifest is None) or
        bytes.fromhex(binding['original_Manifest']['original_bytes_hex']) == manifest, 'Only actual original Manifest bytes')
    cases = [dict(name='actual_original_JAR_and_metadata_replay', passed=True, classes=len(records)),
        dict(name='actual_Manifest_and_layout_PD_without_execution', passed=True)]
    def reject(name, action):
        try:
            action()
        except ValueError as error:
            cases.append(dict(name=name, rejected=True, reason=str(error)))
        else:
            raise AssertionError('Accepted invalid original-JAR source: ' + name)
    base_args = dict(archive_source=Path(proof['inputs']['archive_Source']['path']), base_class=proof['base_ClassID'],
        original_jar=Path(proof['inputs']['original_JAR']['path']), server_lock=Path(proof['inputs']['original_server_lock']['path']))
    other = next(row for row in classes.values() if row['origin']['loader'] == 'vanilla-application'
        and row['origin']['source_id'] != proof['origin_source_id'])
    reject('wrong_source_base_Class', lambda: S.project(argparse.Namespace(**{**base_args, 'base_class': other['id']})))
    lock = json.loads(base_args['server_lock'].read_bytes())
    with tempfile.TemporaryDirectory(prefix='original-JAR-structural-test-', dir=ROOT / '.boom') as temporary:
        output = Path(temporary)
        copied = output / 'same-bytes.jar'
        copied.write_bytes(base_args['original_jar'].read_bytes())
        reject('copy_path_not_the_locked_original', lambda: S.project(argparse.Namespace(**{**base_args, 'original_jar': copied})))
        changed_lock = copy.deepcopy(lock)
        entry = next(row for row in changed_lock['files'] if row['id'] == proof['origin_source_id'])
        entry['path'] = str(copied)
        lock_path = output / 'relocated-lock.json'
        lock_path.write_text(json.dumps(changed_lock))
        reject('path_omitted_lock_fingerprint_cannot_change_CodeSource', lambda: S.project(argparse.Namespace(
            **{**base_args, 'original_jar': copied, 'server_lock': lock_path})))
        content = bytearray(copied.read_bytes())
        content[-1] ^= 1
        copied.write_bytes(content)
        reject('whole_JAR_hash_mismatch', lambda: S.project(argparse.Namespace(
            **{**base_args, 'original_jar': copied, 'server_lock': lock_path})))
        changed_lock = copy.deepcopy(lock)
        next(row for row in changed_lock['files'] if row['id'] == proof['origin_source_id'])['role'] = 'unprovided-role'
        changed_lock['fingerprint'] = S.D.module('original_JAR_lock_identity', ROOT / 'scripts/normal-protection-domains-source.py').lock_identity(changed_lock)
        lock_path = output / 'wrong-role-lock.json'
        lock_path.write_text(json.dumps(changed_lock))
        reject('role_change_changes_original_IR_identity', lambda: S.project(argparse.Namespace(**{**base_args, 'server_lock': lock_path})))
        changed = copy.deepcopy(selection)
        changed['records'][0]['source_PD_domain_index'] += 1
        selected = A.save(output / 'changed-domain.json', changed)
        altered = copy.deepcopy(proof)
        altered['outputs']['selection'] = selected
        altered_ref = A.save(output / 'changed-domain-proof.json', altered)
        reject('changed_PD_record_recomputed_digest', lambda: S.validate(altered_ref['path'], **context))
    if args.default_core_baseline:
        baseline = json.loads(args.default_core_baseline.read_bytes())
        _, _, _, _, expected = S.project(argparse.Namespace(archive_source=Path(baseline['inputs']['archive_Source']['path']),
            base_class=baseline['base_ClassID'], original_jar=None))
        historical = json.loads(Path(baseline['outputs']['selection']['path']).read_bytes())
        S.need(expected == historical, 'Default Core structural projection is unchanged in full')
        cases.append(dict(name='default_Core_complete_selection_regression', passed=True,
            historical_selection_only=A.artifact(args.default_core_baseline)))
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    return A.save(args.receipt, dict(schema='original_JAR_structural_Source_tests_v1', verified=True, Source_only=True,
        Source_verification=A.artifact(args.source_verification), Source_API=A.artifact(S.__file__),
        shared_API=A.artifact(S.D.__file__), test_API=A.artifact(__file__), cases=cases, case_count=len(cases),
        ML_LINK_Native_JVM_Git_executed=False, full_game_ready=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-verification', type=Path, required=True)
    parser.add_argument('--default-core-baseline', type=Path)
    parser.add_argument('--receipt', type=Path, required=True)
    print(json.dumps(run(parser.parse_args())), flush=True)
