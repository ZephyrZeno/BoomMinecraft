"""Exact-pin view tests, including the unchanged downstream capture gate."""
from pathlib import Path
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('frontier_view_API', ROOT / 'scripts/generated-frontier-input-view.py')
C = load('frontier_view_capture_gate', ROOT / 'scripts/generated-reference-int-prepare.py')


def run(output):
    def pin(name):
        return dict(path=name+'.json', digest=dict(size=100, sha256='a'*64))
    parent, pe, cf, raw_ref, capture_ref, proof_ref, frontier_ref = map(
        pin, ['parent', 'PE', 'class', 'raw', 'capture', 'proof', 'frontier'])
    context = dict(actual_parent_ref=parent, current_PE=pe)
    raw = dict(classfile=cf, definition_flags=10, initialize=1)
    capture = dict(raw, available=True, complete_original_arguments_observed=True,
                   parent_build=parent, actual_observation=raw_ref, actual_observation_proof=proof_ref)
    proof = dict(verified=True, actual_build=parent, actual_PE=pe, result=raw_ref)
    frontier = dict(verified=True, actual_build=parent, actual_PE=pe, requested_Classfile=cf,
                    actual_request=raw_ref, inputs=[raw_ref, capture_ref, proof_ref, capture_ref])
    data = {raw_ref['path']: raw, capture_ref['path']: capture, proof_ref['path']: proof}
    class IO:
        def read(self, reference):
            return copy.deepcopy(data[reference['path']])
    original = copy.deepcopy(frontier)
    view = M.normalized_view(frontier, frontier_ref)
    cases = []
    assert frontier == original and view['identical_input_occurrences_removed'] == 1
    assert view['inputs'] == frontier['inputs'][:3]
    cases.append('only repeated identical pin removed; original untouched')
    assert C.captured_request(IO(), context, view) == capture
    cases.append('exact original capture admitted by unchanged gate')
    view['inputs'][0]['digest']['size'] = 101
    assert frontier == original
    cases.append('deep-copy isolation')
    for label, mutate in [
        ('conflicting digest', lambda f: f['inputs'][-1]['digest'].update(sha256='b'*64)),
        ('case alias conflict', lambda f: f['inputs'][-1].update(path='CAPTURE.json')),
        ('unverified frontier', lambda f: f.update(verified=False)),
        ('missing hash pin', lambda f: f['inputs'][-1].pop('digest')),
    ]:
        f=copy.deepcopy(frontier)
        # Separate repeated occurrences before introducing a conflicting pin.
        f['inputs']=[copy.deepcopy(r)for r in f['inputs']]
        mutate(f)
        try: M.normalized_view(f, frontier_ref)
        except ValueError: cases.append(label+' rejected')
        else: raise AssertionError('Accepted '+label)
    other = pin('other-capture'); data[other['path']] = copy.deepcopy(capture)
    f=copy.deepcopy(frontier); f['inputs'].append(other)
    try: C.captured_request(IO(), context, M.normalized_view(f, frontier_ref))
    except ValueError: cases.append('distinct complete observations remain ambiguous')
    else: raise AssertionError('Merged distinct observations')
    data[raw_ref['path']]['definition_flags']=7
    try: C.captured_request(IO(), context, M.normalized_view(frontier, frontier_ref))
    except ValueError: cases.append('changed raw arguments remain rejected')
    else: raise AssertionError('Changed raw arguments admitted')
    output=Path(output); output.mkdir()
    inputs=[C.F.A.artifact(p)for p in [__file__, M.__file__, C.__file__]]
    for reference in inputs: C.F.A.checked(reference)
    receipt=dict(verified=True,case_count=len(cases),cases=cases,inputs=inputs,
                 unchanged_capture_admission_used=True,guest_state_not_touched=True)
    target=output/'verification.json';target.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),receipt=C.F.A.artifact(target))),flush=True)
