"""Check a real ordinary Code batch and refuse hidden metadata obligations."""
from pathlib import Path
import argparse, copy, importlib.util, json

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('code_only_delta_tests', ROOT / 'scripts/original-code-only-delta-source.py')
F = importlib.util.module_from_spec(spec); spec.loader.exec_module(F)


def run(args):
    A = F.A; ref = A.artifact(args.source); source = json.loads(A.checked(ref).read_bytes())
    result = F.qualify(ref, source['namespace'], source['actual_parent'])
    previous = json.loads(A.checked(source['previous_source']).read_bytes())
    current = json.loads(A.checked(source['new_source']).read_bytes()); rejected = []
    uid = result['method_UIDs'][0]
    changes = [
        ('namespace changed', lambda s: s['namespace']['digest'].update(sha256='0' * 64)),
        ('actual parent changed', lambda s: s['actual_parent']['digest'].update(sha256='0' * 64)),
        ('native implementation claimed', lambda s: s.update(new_native_implementations=True)),
        ('Class state added', lambda s: s['source_delta'].update(new_Class_states=[dict(class_id=0)])),
        ('reference static added', lambda s: s['source_delta'].update(new_static_reference_fields=[{}])),
        ('scalar static added', lambda s: s['source_delta'].update(new_static_scalar_fields=[{}])),
        ('new diagnostic obligation', lambda s: s['source_delta'].update(new_diagnostic_symbols=['boom_m0'])),
        ('dispatch data added', lambda s: s['source_delta']['source_map_added_counts'].update(selected_dispatch_tables=1)),
        ('handler data added', lambda s: s['source_delta']['source_map_added_counts'].update(selected_handler_data_sha256=1)),
        ('original body omitted', lambda s: s['source_delta']['new_original_function_sha256'].pop('boom_m' + str(uid) + '_body')),
        ('unrelated stop retired', lambda s: s['source_delta']['removed_diagnostic_symbols'].append('boom_m0')),
    ]
    for label, mutate in changes:
        bad = dict(source, namespace=copy.deepcopy(source['namespace']), actual_parent=copy.deepcopy(source['actual_parent']),
                   source_delta=copy.deepcopy(source['source_delta']))
        mutate(bad)
        try:
            F.shape(bad, previous, current, source['namespace'], source['actual_parent'])
        except ValueError:
            rejected.append(label)
        else:
            raise AssertionError('Accepted ' + label)
    for name in ('<init>', '<clinit>'):
        bad = dict(current, selected_methods=dict(current['selected_methods']))
        bad['selected_methods'][str(uid)] = dict(current['selected_methods'][str(uid)], name=name)
        try:
            F.shape(source, previous, bad, source['namespace'], source['actual_parent'])
        except ValueError:
            rejected.append('reserved initializer ' + name)
        else:
            raise AssertionError('Accepted ' + name)
    inputs = result['inputs'] + [A.artifact(__file__), A.artifact(F.__file__)]
    for item in inputs:
        A.checked(item)
    out = args.output.resolve(); assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True); path = out / 'verification.json'
    path.write_text(json.dumps(dict(verified=True, source=ref, qualification=result, rejected=rejected,
        complete_real_delta_replayed=True, inputs=inputs, inputs_before_after_equal=True,
        Source_only=True, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, methods=len(result['method_UIDs']), refusals=len(rejected), receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
