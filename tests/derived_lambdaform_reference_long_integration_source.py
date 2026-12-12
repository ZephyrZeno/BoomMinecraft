"""Check long MHSI headers/vectors against the full candidate type domain."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'long_image_source_tests', ROOT/'scripts/derived-lambdaform-reference-long-integration-source.py')
I = importlib.util.module_from_spec(spec)
spec.loader.exec_module(I)
F = I.F


def run(args):
    refs = {key: F.A.artifact(getattr(args, key))
            for key in ('namespace', 'carrier', 'support', 'bspc_model')}
    ns, carrier, support, bspc = [F.N.read(refs[key]) for key in refs]
    proof = F.N.read(ns['definition_source'])
    sorts = F.N.checked(bspc['type_sort_table']).read_bytes()
    assembly = F.N.checked(support['assembly']).read_text('utf8')
    # A group uses its original reserved identities inside one larger type bank.
    inner, inverse = I.H.project(I._review_sites, [
        ("len(sorts)==bspc['type_capacity']==namespace['type_capacity']",
         "len(sorts)==bspc['type_capacity']==BATCH_TYPE_CAPACITY")],
        dict(BATCH_TYPE_CAPACITY=bspc['type_capacity']))
    review, wrapper = I.H.project(I.review_sites, [], dict(_review_sites=inner))
    rows = review(proof['entry_shape'], carrier, ns, bspc, sorts, assembly)
    assert len(rows) == len(ns['slots']) == 8
    assert {row['caller'] for row in rows} == {slot['type_id'] for slot in ns['slots']}
    assert all(row['full_user_argument_ids'] == [109941] and row['result'] == 4591 for row in rows)
    cases = [dict(case='all_original_long_sites_and_vectors_checked', verified=True)]

    def reject(label, *, table=sorts, model=bspc, actual=carrier, text=assembly):
        try:
            review(proof['entry_shape'], actual, ns, model, table, text)
        except ValueError as error:
            cases.append(dict(case=label, rejected=True, reason=str(error)))
            return
        raise AssertionError('Accepted corrupted raw long request: ' + label)

    for sort in (0, 1, 6, 8):
        bad = bytearray(sorts)
        bad[bspc['canonical_type_ids']['J']] = sort
        reject('long_sort_' + str(sort), table=bytes(bad))
    reject('complete_sort_domain_truncated', table=sorts[:-1])
    bad_model = copy.deepcopy(bspc)
    bad_model['canonical_type_ids']['J'] = bspc['canonical_type_ids']['I']
    reject('long_canonical_identity_aliased', model=bad_model)
    for label, mutate in [
        ('user_vector_made_reference', lambda s: s['call_sites'][0]['user_parameter_type_ids'].__setitem__(0, 4591)),
        ('user_vector_made_int', lambda s: s['call_sites'][0]['user_parameter_type_ids'].__setitem__(0, 109940)),
        ('logical_argument_padded', lambda s: s['call_sites'][0].update(user_argument_count=2)),
        ('raw_argument_padded', lambda s: s['call_sites'][0].update(raw_argument_count=3)),
        ('raw_receiver_erased', lambda s: s['call_sites'][0]['raw_parameter_type_ids'].__setitem__(0, 109941)),
        ('original_call_PC_erased', lambda s: s['call_sites'][0]['occurrences'].clear()),
        ('return_made_long', lambda s: s['call_sites'][0].update(return_type_id=109941)),
    ]:
        bad = copy.deepcopy(carrier)
        mutate(bad['slots'][0])
        reject(label, actual=bad)
    slot = carrier['slots'][0]
    site = slot['call_sites'][0]
    vector = f"boom_derived_sigpoly_types_{slot['definition']['runtime_type_id']}_{site['constant']} DWORD 109941\n"
    assert assembly.count(vector) == 1
    reject('physical_vector_Source_made_int', text=assembly.replace(vector, vector.replace('109941', '109940'), 1))
    inputs = [*refs.values(), ns['definition_source'], bspc['type_sort_table'], support['assembly'],
              F.A.artifact(__file__), *[F.A.artifact(module.__file__) for module in (I, I.BASE, I.T, F)]]
    for ref in inputs:
        F.A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    out.mkdir(parents=True)
    file = out/'verification.json'
    file.write_text(json.dumps(dict(verified=True, case_count=len(cases), cases=cases,
                                    namespace=refs['namespace'], requests=rows,
                                    capacity_Source_inverse=inverse, long_wrapper_Source_inverse=wrapper,
                                    inputs=inputs, Native_executed=False,
                                    actual_PE_materialized=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, cases=len(cases), proof=F.A.artifact(file))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'carrier', 'support', 'bspc-model', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
