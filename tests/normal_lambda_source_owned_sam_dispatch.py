"""Check current compiler-owned SAM coverage and preserve all previous rows."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('owned_SAM_coverage_test', ROOT / 'scripts/normal-lambda-source-owned-sam-dispatch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
A = M.T.A


def run(args):
    source_ref = A.artifact(args.source)
    source = json.loads(A.checked(source_ref).read_bytes())
    nsref = source['namespace']
    ns = json.loads(A.checked(nsref).read_bytes())
    prefix = json.loads(A.checked(ns['base_prefix']).read_bytes())
    normal = json.loads(A.checked(source['normal_proof']).read_bytes())
    table_ref = A.artifact(args.tables)
    old_ref = A.artifact(args.previous_tables)
    old = json.loads(A.checked(old_ref).read_bytes())
    rejected, prefix_checks = [], []
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)

    def reject(label, action):
        try:
            action()
        except (ValueError, AssertionError):
            rejected.append(label)
            return
        raise AssertionError('Accepted ' + label)

    with M.T.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = M.T.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        qualification = M.T.qualify(sources, nsref, table_ref)
        declarations = {}
        for cls in normal['original_classes']:
            raw = M.T.C.I.Source(A.checked(cls['class_file']).read_bytes())
            first, count = cls['current_method_UID_range']
            assert len(raw.methods) == count
            for i, method in enumerate(raw.methods):
                declarations[first+i] = dict(method, UID=first+i, holder=cls['type_id'])
        records = ns['new_normal_additions']
        covered, facts = M.coverage(records, declarations, qualification, nsref)
        callerless = {g['type_id'] for g in records if g['contract']['interface']['class_id'] == 31131}
        assert callerless and callerless <= covered
        assert all(not row['original_Java_caller_claimed'] for row in facts)
        previous = json.loads(A.checked(old['namespace']).read_bytes())
        current = {(t['member']['uid'], t['member']['interface']): t for t in qualification['tables']}
        assert len(current) == len(old['tables'])
        for t in old['tables']:
            now = current[t['member']['uid'], t['member']['interface']]
            assert {k: v for k, v in now.items() if k != 'rows'} == {k: v for k, v in t.items() if k != 'rows'}
            assert [r for r in now['rows'] if r['receiver'] < previous['type_capacity']] == t['rows']
            prefix_checks.append(dict(member=t['member']['uid'], interface=t['member']['interface'], old_rows=len(t['rows']), new_rows=len(now['rows'])))
        bad = copy.deepcopy(qualification)
        bad['namespace'] = copy.deepcopy(nsref)
        bad['namespace']['digest']['sha256'] = '0' * 64
        reject('stale namespace qualification', lambda: M.coverage(records, declarations, bad, nsref))
        reject('candidate class omitted', lambda: M.coverage(records[:-1], declarations, qualification, nsref))
        forged = copy.deepcopy(records)
        forged[0]['methods'][2]['id'] = 0
        reject('candidate method UID forged', lambda: M.coverage(forged, declarations, qualification, nsref))
        changed = copy.deepcopy(declarations)
        target = facts[0]['original_declaration']
        changed[target]['access'] |= 8
        reject('original SAM flags forged', lambda: M.coverage(records, changed, qualification, nsref))
        changed = copy.deepcopy(qualification)
        entry = next(row for t in changed['tables'] for row in t['rows'] if row['receiver'] in callerless)
        entry['target'] = 0
        reject('real generated SAM target replaced', lambda: M.coverage(records, declarations, changed, nsref))
        # The independent raw-Class reader rejects pruning outside this batch,
        # as well as pruning current SAM receivers.
        image = M.T.Image(sources, nsref)
        proof = json.loads(A.checked(table_ref).read_bytes())
        nonempty = next(i for i, t in enumerate(proof['tables']) if t['rows'])
        bad = copy.deepcopy(proof)
        bad['tables'][nonempty]['rows'].pop(0)
        reject('retained receiver row pruned', lambda: M.T.validate_tables(image, bad))
        inputs = qualification['inputs'] + [source_ref, old_ref, source['normal_proof'],
                                            A.artifact(__file__), A.artifact(M.__file__)]
    for ref in inputs:
        A.checked(ref)
    receipt = dict(verified=True, source=source_ref, tables=table_ref, previous_tables=old_ref,
                   coverage_types=sorted(covered), coverage_rows=facts, callerless_types=sorted(callerless),
                   original_table_prefix_checks=prefix_checks, rejected=rejected, inputs=inputs,
                   inputs_before_after_equal=True, all_previous_receivers_preserved=True,
                   no_original_Java_caller_fabricated=True, physical_object_and_graph_admission_pending=True,
                   original_game_executed=False, full_game_ready=False)
    path = out / 'verification.json'
    with path.open('x', encoding='utf-8') as stream:
        json.dump(receipt, stream, indent=2)
    print(json.dumps(dict(verified=True, covered=len(covered), callerless=len(callerless),
                          prefix_tables=len(prefix_checks), refusals=len(rejected), receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'tables', 'previous-tables', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
