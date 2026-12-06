"""Qualify retained initializer ownership against original Class and real Source."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('retained_initializer_test_API', ROOT / 'scripts/original-retained-initializer-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
A = M.A


def run(args):
    def read(ref):
        return json.loads(A.checked(ref).read_bytes())

    receipt = A.artifact(args.qualification)
    proof = read(receipt)
    assert proof['verified'] and proof['original_logical_manifests_unchanged']
    assert len(proof['qualified_initializers']) == 1
    qref, = proof['qualified_initializers']
    q = read(qref)
    source = read(proof['original_Source'])
    current, previous = read(source['new_source']), read(proof['original_previous'])
    initializer = read(proof['inputs'][0])
    selection = read(initializer['selection'])
    record, = [r for r in selection['records'] if r['class_id'] == q['class_id']]
    actual = A.checked(q['actual_owner']['assembly']).read_text(encoding='utf-8')
    original = A.checked(record['original_Source']).read_text(encoding='utf-8')
    namespace_ref = proof['namespace']
    namespace = read(namespace_ref)
    prefix = read(namespace['base_prefix'])
    registered = [q['root_span']]
    inputs = dict(root_span=q['root_span'], registered_spans=registered,
                  physical_root=q['physical_root'], actual_owner=q['actual_owner'],
                  actual_objects=[q['actual_owner']['object']])
    rejections = []

    def reject(label, action):
        try:
            action()
        except (ValueError, AssertionError):
            rejections.append(label)
        else:
            raise AssertionError('Accepted ' + label)

    with M.I.L.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = M.I.L.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        qualify = lambda text=actual, **kw: M.qualify(sources, q['source_state'], record, text, original, **dict(inputs, **kw))
        assert qualify() == q
        reject('guarded helper replaced by unguarded compiler trampoline', lambda: qualify(actual.replace(q['retained_executable_Source'], q['canonical_original_Source'])))
        reject('seeded initialized state', lambda: qualify(actual.replace(q['retained_descriptor'], q['retained_descriptor'].replace('DWORD 0434C4153h,2,0,0', 'DWORD 0434C4153h,2,1,0'))))
        reject('duplicate descriptor', lambda: qualify(actual + q['retained_descriptor']))
        reject('missing registered bank', lambda: qualify(registered_spans=[]))
        reject('duplicate root registration', lambda: qualify(registered_spans=registered*2))
        reject('wrong registered count', lambda: qualify(registered_spans=[dict(q['root_span'], count=q['root_span']['count']+1)]))
        reject('unproved physical root', lambda: qualify(physical_root=dict(q['physical_root'], verified=False)))
        reject('root outside bank', lambda: qualify(physical_root=dict(q['physical_root'], offset_cells=q['root_span']['count'])))
        reject('negative root offset', lambda: qualify(physical_root=dict(q['physical_root'], offset_cells=-1)))
        reject('root in another section', lambda: qualify(physical_root=dict(q['physical_root'], section_matches=False)))
        reject('nonzero failure root', lambda: qualify(physical_root=dict(q['physical_root'], zero_initialized=False)))
        reject('missing actual object', lambda: qualify(actual_objects=[]))
        reject('duplicate actual object', lambda: qualify(actual_objects=inputs['actual_objects']*2))
    before = copy.deepcopy((previous, current, q))
    view, delta, ownership = M.effective_baseline(previous, current, [q])
    assert (previous, current, q) == before and ownership['original_logical_inputs_unchanged']
    assert view == read(proof['effective_baseline']) and delta == proof['physical_delta']
    assert len(delta['new_method_ids']) == len(source['source_delta']['new_method_ids'])
    assert q['initializer_symbol'] not in delta['new_original_function_sha256']
    reject('duplicate retained qualification', lambda: M.effective_baseline(previous, current, [q, q]))
    reject('unchecked qualification', lambda: M.effective_baseline(previous, current, [dict(q, verified=False)]))
    reject('changed canonical procedure hash', lambda: M.effective_baseline(previous, current, [dict(q, canonical_function_SHA256='0'*64)]))
    reject('already selected retained Class', lambda: M.effective_baseline(view, current, [q]))
    assert (previous, current, q) == before
    refs = [receipt, qref, proof['original_Source'], proof['original_previous'], source['new_source'],
            proof['effective_baseline'], namespace_ref, namespace['base_prefix'],
            q['actual_owner']['assembly'], q['actual_owner']['object'], initializer['selection'],
            record['original_Source'], *proof['inputs'], A.artifact(M.__file__), A.artifact(__file__)]
    for ref in refs:
        A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    result = dict(verified=True, qualification=receipt, unchanged_logical_inputs=True,
                  actual_guarded_Source_equal=True, physical_original_delta=delta,
                  refusals=rejections, inputs=refs, Native_executed=False, full_game_ready=False)
    path = out / 'verification.json'
    path.write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(dict(verified=True, retained_classes=1, original_methods=len(delta['new_method_ids']),
                         refusals=len(rejections), receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qualification', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
