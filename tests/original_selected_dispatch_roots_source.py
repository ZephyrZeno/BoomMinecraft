"""Check missing Code discovery for previously selected original callers."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]


def run(args):
    spec = importlib.util.spec_from_file_location('selected_dispatch_roots_checks', ROOT / 'scripts/original-selected-dispatch-roots-source.py')
    F = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(F)
    A = F.A
    proof_ref = A.artifact(args.discovery)
    proof = json.loads(A.checked(proof_ref).read_bytes())
    current = json.loads(A.checked(proof['previous_source']).read_bytes())
    ns = json.loads(A.checked(proof['namespace']).read_bytes())
    prefix = json.loads(A.checked(ns['base_prefix']).read_bytes())
    inputs = {ref['path']: ref for ref in [proof_ref, proof['previous_source'], proof['namespace'],
                                         ns['base_prefix'], A.artifact(__file__), A.artifact(F.__file__)]}
    for ref in proof['inputs']:
        A.checked(ref)
        inputs[ref['path']] = ref
    rejected = []
    with F.T.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.T.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        # Exercise the actual previously selected defaultsTo overload, whose
        # target still stopped in the published native program.
        callers = [489120]
        result = F.discover(sources, current, callers)
        assert result['verified'] and 489121 in [row['UID'] for row in result['original_method_roots']]
        assert set(result['sites']) <= set(proof['sites']) and set(result['tables']) <= set(proof['tables'])
        assert result['all_original_receivers_retained'] and result['already_selected_sites_replayed']
        assert not result['source_selection_changed'] and result['Java_implementations_supplied'] == 0
        assert not result['Native_executed'] and not result['full_game_ready']
        # Deferring Code classification must retain every receiver, table,
        # instruction and missing target; it cannot shrink the runtime graph.
        deferred = F.discover(sources, current, callers, target_Class_ids=[49839])
        for key in ('sites', 'tables', 'original_callers', 'replay_assembly', 'unselected_target_UIDs'):
            assert deferred[key] == result[key]
        assert not deferred['original_method_roots'] and not deferred['abstract_or_native_targets']
        assert sorted(row['UID'] for row in deferred['deferred_targets']) == result['unselected_target_UIDs']
        assert result['checked_artifact_cache']['complete_source_inverse']['whole_original_function_inverse']
        assert result['checked_artifact_cache']['original_Class_reader_inverse']['whole_original_function_inverse']
        label = result['sites'][0]
        ident = result['tables'][0]

        def reject(name, edit, requested=None):
            candidate = dict(current)
            for key in ('selected_methods', 'selected_dispatch_sites', 'selected_dispatch_tables', 'selected_dispatch_data_sha256'):
                candidate[key] = dict(current[key])
            candidate['selected_methods']['489120'] = dict(current['selected_methods']['489120'])
            candidate['selected_dispatch_sites'][label] = copy.deepcopy(current['selected_dispatch_sites'][label])
            candidate['selected_dispatch_tables'][ident] = copy.deepcopy(current['selected_dispatch_tables'][ident])
            edit(candidate)
            try:
                F.discover(sources, candidate, callers if requested is None else requested)
            except ValueError:
                rejected.append(name)
                return
            raise AssertionError('Unexpected acceptance: ' + name)

        reject('empty_callers', lambda c: None, [])
        reject('unselected_caller', lambda c: None, [489121])
        reject('boolean_caller', lambda c: None, [True])
        reject('receiver_pruning', lambda c: c['selected_dispatch_tables'][ident].update(rows=[]))
        reject('changed_caller_Code', lambda c: c['selected_methods']['489120'].update(code_sha256='0' * 64))
        reject('changed_site_Class', lambda c: c['selected_dispatch_sites'][label].update(class_sha256='0' * 64))
        reject('hidden_caller_membership', lambda c: c['selected_dispatch_sites'][label].update(caller_methods=[-1]))
        reject('changed_fragment_digest', lambda c: c['selected_dispatch_data_sha256'].update({'boom_batch_vtable' + ident: '0' * 64}))
        for ref in result['inputs']:
            A.checked(ref)
            inputs[ref['path']] = ref
    for ref in inputs.values():
        A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    receipt = dict(verified=True, discovery=proof_ref, original_caller_UID=489120, original_missing_target_UID=489121,
                   replayed_sites=result['sites'], replayed_tables=result['tables'], rejected=rejected,
                   scoped_classification_keeps_complete_original_tables=True,
                   source_selection_changed=False, Java_implementations_supplied=0,
                   inputs=list(inputs.values()), inputs_before_after_equal=True, Native_executed=False, full_game_ready=False)
    (out / 'verification.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, rejected=len(rejected))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--discovery', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
