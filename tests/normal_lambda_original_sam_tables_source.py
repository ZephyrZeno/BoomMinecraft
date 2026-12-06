"""Replay missing SAM table admission against original Class and cached ASM."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import zipfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('original_SAM_admission_tests', ROOT / 'scripts/normal-lambda-original-sam-tables-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def run(args):
    A = F.A
    proof_ref = A.artifact(args.source)
    proof = json.loads(A.checked(proof_ref).read_bytes())
    ns_ref = proof['namespace']
    ns = json.loads(A.checked(ns_ref).read_bytes())
    prefix = json.loads(A.checked(ns['base_prefix']).read_bytes())
    code = json.loads(A.checked(proof['original_Source']).read_bytes())
    current = json.loads(A.checked(code['new_source']).read_bytes())
    base = json.loads(A.checked(proof['available_Source']).read_bytes())
    available = {int(x) for x in F.re.findall(r'^boom_batch_vtable(\d+) DWORD ', A.checked(base['assembly']).read_text(encoding='utf8'), F.re.M)}
    owned = json.loads(A.checked(proof['owned_Source']).read_bytes())
    covered = {g['type_id'] for g in ns['new_normal_additions'] for t in owned['tables']
               if t['member']['interface'] and t['member']['class_id'] in g['type']['ancestors']
               and (t['member']['name'], t['member']['descriptor']) == (g['methods'][2]['name'], g['methods'][2]['descriptor'])
               and any(r == dict(receiver=g['type_id'], target=g['methods'][2]['id'], error=0) for r in t['rows'])}
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    rejected = []

    def reject(label, call):
        try:
            call()
        except ValueError:
            rejected.append(label)
            return
        raise AssertionError('Unexpected SAM admission: '+label)

    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        def replay(selection=current):
            return F.project(sources, ns_ref, selection, available_table_ids=available, owned_type_ids=covered)
        result = replay()
        assert all(proof[k] == value for k, value in result.items())
        assert result['bindings'] and result['tables'] and not result['Code_selected']
        nonpublic = [r for r in result['bindings'] if not r['interface_access'] & 1]
        assert nonpublic, 'Actual nonpublic interface coverage required'
        assert any(t['original_table']['rows'] for t in result['tables']), 'Original receiver/error rows required'
        assert any(not t['original_table']['rows'] for t in result['tables']), 'Empty original domains must remain valid'
        assert any(r['target'] is None and r['error'] for t in result['tables'] for r in t['original_table']['rows'])
        bad = dict(current, selected_dispatch_tables=dict(current['selected_dispatch_tables']))
        first = result['tables'][0]['original_table']
        bad['selected_dispatch_tables'][str(first['id'])] = first
        reject('previously selected table cannot acquire a second owner', lambda: replay(bad))
        reject('foreign owned coverage cannot hide a missing SAM', lambda: F.project(
            sources, ns_ref, current, available_table_ids=available, owned_type_ids=covered | {ns['type_capacity']}))
        original_index = sources.summary['dispatch']['index']
        with zipfile.ZipFile(A.checked(original_index)) as archive:
            entries = {name: archive.read(name) for name in archive.namelist()}
        original_tables = [json.loads(line) for line in entries['tables.jsonl'].splitlines()]
        live = next(t['original_table']['id'] for t in result['tables'] if t['original_table']['rows'])
        mutations = (
            ('original receiver omitted', lambda t: t['rows'].pop()),
            ('original target replaced', lambda t: next(r for r in t['rows'] if r['target'] is not None).update(target=0)),
            ('original error row converted to success', lambda t: next(r for r in t['rows'] if r['target'] is None).update(target=0, error=0)),
        )
        for index, (label, mutate) in enumerate(mutations):
            changed = copy.deepcopy(original_tables)
            mutate(next(t for t in changed if t['id'] == live))
            fixture = out / ('rejected-dispatch-'+str(index)+'.zip')
            with zipfile.ZipFile(fixture, 'w', zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
                for name, data in entries.items():
                    archive.writestr(name, b''.join((json.dumps(t)+'\n').encode() for t in changed) if name == 'tables.jsonl' else data)
            sources.summary['dispatch']['index'] = A.artifact(fixture)
            try:
                reject(label, replay)
            finally:
                sources.summary['dispatch']['index'] = original_index
                fixture.unlink()
        inputs = [proof_ref, proof['original_Source'], code['new_source'], proof['available_Source'],
                  base['assembly'], proof['owned_Source'], *result['inputs'], A.artifact(F.__file__), A.artifact(__file__)]
        for ref in inputs:
            A.checked(ref)
    receipt = dict(verified=True, source=proof_ref, namespace=ns_ref, tables=len(result['tables']),
                   generated_bindings=len(result['bindings']), nonpublic_interface_bindings=len(nonpublic),
                   original_rows=sum(len(t['original_table']['rows']) for t in result['tables']),
                   retained_derived_rows=sum(len(t['retained_derived_rows']) for t in result['tables']),
                   original_target_UIDs=result['original_target_UIDs'], rejected=rejected,
                   inputs=inputs, inputs_before_after_equal=True, original_game_executed=False, full_game_ready=False)
    path = out / 'verification.json'
    path.write_text(json.dumps(receipt, indent=2)+'\n', encoding='utf8')
    print(json.dumps({k: receipt[k] for k in ('verified','tables','generated_bindings','nonpublic_interface_bindings','original_rows','retained_derived_rows')} | dict(refusals=len(rejected), receipt=A.artifact(path))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(parser.parse_args())
