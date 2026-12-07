"""Replay real empty original SAM domains without inventing receiver rows."""
from pathlib import Path
import argparse, copy, importlib.util, json, re

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('empty_original_SAM_API', ROOT / 'scripts/normal-lambda-original-sam-tables-source.py')
F = importlib.util.module_from_spec(spec); spec.loader.exec_module(F)


def run(args):
    A = F.A; source_ref = A.artifact(args.source)
    proof = json.loads(A.checked(source_ref).read_bytes()); ns_ref = proof['namespace']
    ns = json.loads(A.checked(ns_ref).read_bytes()); prefix = json.loads(A.checked(ns['base_prefix']).read_bytes())
    code = json.loads(A.checked(proof['original_Source']).read_bytes())
    current = json.loads(A.checked(code['new_source']).read_bytes())
    owner = proof['actual_available_owner']
    available = {int(v) for v in re.findall(r'^boom_batch_vtable(\d+) DWORD ', A.checked(owner['assembly']).read_text(encoding='utf8'), re.M)}
    assert proof['verified'] and proof['tables'] and all(not t['original_table']['rows'] for t in proof['tables'])
    assert proof['original_target_UIDs'] == [] and not proof['Code_selected'] and not proof['original_Java_caller_claimed']
    rejected = []

    def reject(label, call):
        try:
            call()
        except ValueError:
            rejected.append(label)
        else:
            raise AssertionError('Accepted ' + label)

    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        result = F.project(sources, ns_ref, current, available_table_ids=available)
        assert all(proof[k] == v for k, v in result.items() if k != 'inputs')
        assert all(ref in proof['inputs'] for ref in result['inputs'])
        for table in result['tables']:
            original = table['original_table']; assert original['interface'] and original['array_target'] is None and original['array_error'] == 13
            assert table['retained_derived_rows'] == []
        assert all(r['interface_access'] & 0x200 for r in result['bindings'])
        ident = str(result['tables'][0]['original_table']['id'])
        changed = copy.deepcopy(current); changed['selected_dispatch_tables'][ident] = result['tables'][0]['original_table']
        reject('selected table admitted twice', lambda: F.project(sources, ns_ref, changed, available_table_ids=available))
        reject('already physically available table duplicated', lambda: F.project(sources, ns_ref, current, available_table_ids=available | {int(ident)}))
        reject('owned coverage outside cohort', lambda: F.project(sources, ns_ref, current, available_table_ids=available, owned_type_ids={ns['old_type_capacity'] - 1}))
        bad_ref = copy.deepcopy(ns_ref); bad_ref['digest']['sha256'] = '0' * 64
        reject('namespace identity changed', lambda: F.project(sources, bad_ref, current, available_table_ids=available))
    inputs = [source_ref, ns_ref, proof['original_Source'], code['new_source'], owner['assembly'], owner['object'], A.artifact(__file__), A.artifact(F.__file__), *result['inputs']]
    seen = {}
    for ref in inputs:
        key = json.dumps(ref, sort_keys=True)
        if key not in seen:
            A.checked(ref); seen[key] = ref
    out = args.output.resolve(); assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True); path = out / 'verification.json'
    path.write_text(json.dumps(dict(verified=True, source=source_ref, namespace=ns_ref,
        tables=len(result['tables']), actual_empty_original_domains=True,
        complete_original_Class_and_cached_fragment_replayed=True, original_targets_invented=0,
        original_interface_access_unchanged=True, rejected=rejected, inputs=list(seen.values()),
        inputs_before_after_equal=True, Source_only=True, original_game_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, tables=len(result['tables']), refusals=len(rejected), receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
