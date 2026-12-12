"""Replay all original static-long keys, bindings and every-PC reference map."""
import argparse
import copy
import importlib.util
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(args):
    P = load('static_long_support_test_IO', args.context)
    S = load('static_long_support_test_API', ROOT/'scripts/derived-lambdaform-static-long-support-source.py')
    prep_ref = P.artifact(args.preparation)
    prep = P.read(prep_ref)
    namespace = P.read(prep['namespace'])
    carrier_ref = P.artifact(args.compiler_slots)
    carrier = P.read(carrier_ref)
    accepted, rejected = [], []

    def reject(name, call):
        try:
            call()
        except (ValueError, AssertionError):
            rejected.append(name)
        else:
            raise AssertionError('Accepted ' + name)

    models = [slot['call_sites'][0]['key_model'] for slot in carrier['slots']]
    for model in models:
        packet = S.K.validate_model(model)
        assert model['full_return_type_ID'] == model['canonical_type_ids']['J'] == 109941
        assert struct.unpack_from('<I', packet, 28)[0] == 109941
        assert model['original_native_declaration']['UID'] == 46748
    accepted.append('all original reserved keys retain long result and declaration46748')
    for name, field, value in (
        ('virtual kind', 'signature_kind', 1), ('special kind', 'signature_kind', 3),
        ('implicit receiver', 'implicit_MethodHandle_receiver', True),
        ('existing receiver', 'first_user_is_existing_receiver', True),
        ('wrong name', 'name', 'linkToSpecial'),
        ('legacy schema', 'schema', S.K.BASE.SCHEMA),
        ('reference result', 'full_return_type_ID', 4591),
        ('int result', 'full_return_type_ID', 109940),
        ('void result', 'full_return_type_ID', 109944),
        ('incomplete full packet', 'canonical_BSGN_hex', models[0]['canonical_BSGN_hex'][:-8]),
    ):
        bad = copy.deepcopy(models[0])
        bad[field] = value
        reject(name, lambda bad=bad: S.K.validate_model(bad))
    bad = copy.deepcopy(models[0])
    bad['canonical_type_ids']['J'] = bad['canonical_type_ids']['Object']
    reject('long canonical identity aliases Object', lambda: S.K.validate_model(bad))
    bad = copy.deepcopy(models[0])
    bad['canonical_type_ids'].pop('J')
    reject('missing canonical long identity', lambda: S.K.validate_model(bad))
    with S.F.C.S.base_scope(Path(P.context()['prefix']['base']['batch']),
                             Path(P.context()['prefix']['base']['plan'])):
        context = P.context()
        sources = S.F.C.Sources(Path(context['prefix']['base']['batch']),
                                Path(context['prefix']['base']['plan']))
        assert len(S.validate(sources, namespace, carrier, prep['definition_source'])) == len(carrier['slots'])
        accepted.append('all original ClassData bindings and every-PC reference maps replay')
        shape = P.read(prep['definition_source'])['entry_shape']
        changes = [
            ('return value marked as reference', lambda slot: next(row for row in slot['methods'][0]['reference_maps']
                if row['pc'] == shape['return_PC'])['operand_values'].append(0)),
            ('int argument local marked as reference', lambda slot: slot['methods'][0]['reference_maps'][0]['local_slots'].append(2)),
            ('missing saved MemberName root', lambda slot: next(row for row in slot['methods'][0]['reference_maps']
                if row['pc'] == shape['static_PC'])['local_slots'].remove(shape['member_local'])),
            ('scalar operand marked as reference', lambda slot: next(row for row in slot['methods'][0]['reference_maps']
                if row['pc'] == shape['static_PC'])['operand_values'].insert(1, 1)),
            ('wrong result identity', lambda slot: slot['call_sites'][0].update(return_type_id=109940)),
            ('wrong original call PC', lambda slot: slot['call_sites'][0]['occurrences'][0].update(PC=0)),
        ]
        def helper(slot):
            next(row for row in slot['bindings'] if row['kind'] == 'NormalStatic')['code_sha256'] = '0'*64
        changes.append(('wrong original helper Code', helper))
        for name, change in changes:
            bad_carrier = copy.deepcopy(carrier)
            change(bad_carrier['slots'][0])
            reject(name, lambda bad_carrier=bad_carrier:
                S.validate(sources, namespace, bad_carrier, prep['definition_source']))
        bad_carrier = copy.deepcopy(carrier)
        bad_carrier['current_BSPC_owner']['role'] = 'unselected-types'
        reject('foreign BSPC owner', lambda: S.validate(sources, namespace, bad_carrier, prep['definition_source']))
        bad_carrier = copy.deepcopy(carrier)
        for slot in bad_carrier['slots']:
            slot['call_sites'][0]['key_model']['canonical_type_ids'].pop('J')
        reject('missing long from complete original type binding',
               lambda: S.validate(sources, namespace, bad_carrier, prep['definition_source']))
    inputs = [prep_ref, carrier_ref, prep['namespace'], prep['definition_source']]
    inputs += [P.artifact(module.__file__) for module in (S, S.F, S.K, S.J, S.T)]
    inputs.append(P.artifact(__file__))
    for ref in inputs:
        P.checked(ref)
    output = args.output.resolve()
    assert output.is_relative_to(ROOT/'.boom') and not output.exists()
    result = P.save(output/'verification.json', dict(verified=True, accepted=accepted,
        rejected=rejected, inputs=inputs, inputs_before_after_equal=True,
        Native_or_JVM_or_Game_executed=False, full_game_ready=False))
    print('Verified static-long support: '+str(len(accepted))+' accepted, '+str(len(rejected))+' rejected; '+result['path'], flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('context', 'preparation', 'compiler-slots', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    run(parser.parse_args())
