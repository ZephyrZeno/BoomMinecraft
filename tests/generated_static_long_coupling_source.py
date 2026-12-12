"""Replay static-long image coupling and reject stale proposal/signature data."""
import argparse
import copy
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(args):
    P = load('static_long_coupling_test_IO', args.context)
    M = load('static_long_coupling_test_API', ROOT/'scripts/generated-static-long-coupling-source.py')
    context = P.context()
    prep_ref = P.artifact(args.preparation)
    prep = P.read(prep_ref)
    namespace = P.read(prep['namespace'])
    carrier_ref = P.artifact(args.compiler_slots)
    carrier = P.read(carrier_ref)
    support_ref = P.artifact(args.support)
    support = P.read(support_ref)
    assembly = P.checked(support['assembly']).read_text('utf8')
    bspc_ref = P.artifact(args.bspc)
    bspc = P.read(bspc_ref)
    sorts = P.checked(bspc['type_sort_table']).read_bytes()
    proof = P.read(prep['definition_source'])
    accepted, rejected = [], []

    def reject(name, call):
        try:
            call()
        except (ValueError, AssertionError):
            rejected.append(name)
        else:
            raise AssertionError('Accepted ' + name)

    views = M.partition(namespace)
    assert len(views) == 1 and len(views[0]['slots']) == len(namespace['slots'])
    accepted.append('one exact original static-long source and complete identity/root suffix')
    rows = M.review_sites(proof['entry_shape'], carrier, namespace, bspc, sorts, assembly)
    assert len(rows) == len(namespace['slots']) and all(row['complete_BSGN'] for row in rows)
    accepted.append('every original static-long full key and emitted assembly span')
    with M.F.C.S.base_scope(Path(context['prefix']['base']['batch']),
                             Path(context['prefix']['base']['plan'])):
        sources = M.F.C.Sources(Path(context['prefix']['base']['batch']),
                                Path(context['prefix']['base']['plan']))
        classes, inputs = M.validate(sources, context['namespace'], namespace)
        assert len(classes) == 1
        accepted.append('whole actual-base observation and mixed reservation replay')
    for name, field, value in (
        ('earlier batch groups inherited', 'batch_groups', context['namespace']['batch_groups']),
        ('earlier batch-only marker inherited', 'batch_only', True),
        ('wrong old method cursor', 'old_method_capacity', namespace['old_method_capacity'] - 1),
        ('missing physical roots', 'new_failure_root_spans', []),
    ):
        bad = dict(namespace, **{field: value})
        reject(name, lambda bad=bad: M.partition(bad))
    wrong_sorts = bytearray(sorts)
    wrong_sorts[109941] = 1
    reject('long sort changed into reference', lambda: M.review_sites(
        proof['entry_shape'], carrier, namespace, bspc, wrong_sorts, assembly))
    reject('missing full key assembly', lambda: M.review_sites(
        proof['entry_shape'], carrier, namespace, bspc, sorts, ''))
    changes = [
        ('wrong return type', lambda site: site.update(return_type_id=109940)),
        ('wrong intrinsic kind', lambda site: site.update(signature_kind=3)),
        ('implicit control population', lambda site: site.update(raw_argument_count=site['raw_argument_count']+1)),
        ('wrong original declaration', lambda site: site.update(original_declaration_uid=46747)),
        ('wrong original PC', lambda site: site['occurrences'][0].update(PC=0)),
        ('wrong terminal MemberName', lambda site: site['raw_parameter_type_ids'].__setitem__(-1, 4591)),
        ('wrong complete key packet', lambda site: site['key_model'].update(canonical_BSGN_hex='00')),
    ]
    for name, change in changes:
        bad = copy.deepcopy(carrier)
        change(bad['slots'][0]['call_sites'][0])
        reject(name, lambda bad=bad: M.review_sites(
            proof['entry_shape'], bad, namespace, bspc, sorts, assembly))
    inputs += [prep_ref, prep['namespace'], carrier_ref, support_ref, bspc_ref,
               support['assembly'], bspc['type_sort_table'], P.artifact(__file__), P.artifact(M.__file__)]
    for ref in inputs:
        P.checked(ref)
    output = args.output.resolve()
    assert output.is_relative_to(ROOT/'.boom') and not output.exists()
    result = P.save(output/'verification.json', dict(verified=True, accepted=accepted,
        rejected=rejected, inputs=inputs, inputs_before_after_equal=True,
        Native_or_JVM_or_Game_executed=False, full_game_ready=False))
    print('Verified static-long coupling: '+str(len(accepted))+' accepted, '+str(len(rejected))+' rejected; '+result['path'], flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('context', 'preparation', 'compiler-slots', 'support', 'bspc', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(parser.parse_args())
