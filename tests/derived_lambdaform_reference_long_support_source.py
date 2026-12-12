"""Replay complete long support ASM and reject corrupted carriers/GC maps."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = load('long_support_tests', 'derived-lambdaform-reference-long-support-source.py')
X = load('long_Context_tests', 'derived-lambdaform-reference-composition-context-source.py')
F = S.F


def run(args):
    refs = {key: F.A.artifact(getattr(args, key))
            for key in ('namespace', 'compiler_slots', 'support_source', 'code_source', 'preparation')}
    ns, carrier, support, code, prep = [F.N.read(refs[key]) for key in refs]
    proof, prefix = F.N.read(ns['definition_source']), F.N.read(ns['base_prefix'])
    canonical = S.check_current_types(F.N.checked(prep['current_BSPC_Source']).read_text('utf8'),
                                       prep['current_canonical_types']['type_capacity'])
    assert canonical == prep['current_canonical_types']
    assert S.argument_types('(J)' + F.OBJECT) == [canonical['canonical_type_ids']['J']]
    assert S.return_type_id('(J)J') == canonical['canonical_type_ids']['J']
    assert carrier['namespace'] == support['namespace'] == code['namespace'] == refs['namespace']
    cases = [dict(case='whole_canonical_long_type_domain', verified=True)]
    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        result = S.assembly(sources, ns, carrier, ns['definition_source'],
                            support['source_epoch'], support['namespace_token'], support['root_span']['symbol'])
        assert result.pop('assembly').encode() == F.N.checked(support['assembly']).read_bytes()
        assert all(result[key] == support[key] for key in result)
        cases.append(dict(case='whole_original_support_replayed', verified=True))

        def qualified(actual, parent, capture):
            assert actual is sources and parent == ns['parent'] and capture == ns['capture']
            return proof

        private_f = types.SimpleNamespace(**dict(F.__dict__, qualify=qualified))
        validate = types.FunctionType(S._validate.__code__, dict(
            S._validate.__globals__, F=private_f), S._validate.__name__)

        def reject(label, mutate):
            bad = copy.deepcopy(carrier)
            mutate(bad['slots'][0])
            try:
                validate(sources, ns, bad, ns['definition_source'])
            except ValueError as error:
                cases.append(dict(case=label, rejected=True, reason=str(error)))
                return
            raise AssertionError('Accepted corrupted carrier: ' + label)

        def field(slot):
            return next(row for row in slot['bindings'] if row['kind'] == 'InstanceField')

        def at(slot, pc):
            return next(row for row in slot['methods'][0]['reference_maps'] if row['pc'] == pc)

        pc = proof['entry_shape']['invoke_PCs'][0]
        for label, mutate in [
            ('long_user_made_reference', lambda s: s['call_sites'][0]['user_parameter_type_ids'].__setitem__(0, 4591)),
            ('long_user_made_int', lambda s: s['call_sites'][0]['user_parameter_type_ids'].__setitem__(0, 109940)),
            ('long_raw_made_reference', lambda s: s['call_sites'][0]['raw_parameter_type_ids'].__setitem__(1, 4591)),
            ('long_raw_made_int', lambda s: s['call_sites'][0]['raw_parameter_type_ids'].__setitem__(1, 109940)),
            ('logical_argument_count_padded', lambda s: s['call_sites'][0].update(user_argument_count=2)),
            ('raw_argument_count_padded', lambda s: s['call_sites'][0].update(raw_argument_count=3)),
            ('implicit_receiver_erased', lambda s: s['call_sites'][0]['raw_parameter_type_ids'].__setitem__(0, 109941)),
            ('Object_result_made_long', lambda s: s['call_sites'][0].update(return_type_id=109941)),
            ('Object_result_made_int', lambda s: s['call_sites'][0].update(return_type_id=109940)),
            ('Object_result_made_void', lambda s: s['call_sites'][0].update(return_type_id=109944)),
            ('invokeBasic_made_Exact', lambda s: s['call_sites'][0].update(mode=1)),
            ('call_occurrence_lost', lambda s: s['call_sites'][0]['occurrences'].clear()),
            ('caller_identity_changed', lambda s: s['call_sites'][0].update(caller_type_id=4591)),
            ('long_head_as_GC_root', lambda s: at(s, 0)['local_slots'].append(2)),
            ('long_TOP_as_GC_root', lambda s: at(s, 0)['local_slots'].append(3)),
            ('long_operand_as_GC_root', lambda s: at(s, pc).update(operand_values=[0, 1])),
            ('MethodHandle_operand_root_lost', lambda s: at(s, pc).update(operand_values=[])),
            ('temporary_reference_root_lost', lambda s: at(s, pc)['local_slots'].remove(4)),
            ('Object_result_root_lost', lambda s: at(s, proof['entry_shape']['return_PC']).update(operand_values=[])),
            ('field_offset_changed', lambda s: field(s).update(offset=0)),
            ('field_identity_changed', lambda s: field(s).update(field_id=1)),
            ('field_width_changed', lambda s: field(s).update(storage_bytes=4)),
            ('field_provenance_row_changed', lambda s: field(s).update(metadata_pointer='/rows/999')),
            ('initializer_Code_changed', lambda s: s['methods'][1].update(code_sha256='0' * 64)),
            ('original_instruction_lost', lambda s: s['methods'][0]['original_PC_sequence'].pop()),
        ]:
            reject(label, mutate)
    parts = []
    for slot in carrier['slots']:
        text, inverse = X.project(F.N.checked(slot['assembly']).read_text('utf8'), slot)
        assert inverse['complete_original_Source_inverse'] and not inverse['new_external_helpers']
        parts.append(text)
    assert F.N.checked(code['assembly']).read_text('utf8').split('.code\n', 1)[1] == '\n'.join(parts) + '\nEND\n'
    cases.append(dict(case='whole_original_Context_pass_replayed', verified=True))
    inputs = [*refs.values(), ns['definition_source'], prep['current_BSPC_Source'],
              support['assembly'], code['assembly'], *[slot['assembly'] for slot in carrier['slots']],
              *[F.A.artifact(module.__file__) for module in (S, X, F)], F.A.artifact(__file__)]
    for pin in inputs:
        F.A.checked(pin)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    out.mkdir(parents=True)
    file = out/'verification.json'
    file.write_text(json.dumps(dict(verified=True, case_count=len(cases), cases=cases, inputs=inputs,
                                    whole_support_and_Context_replayed=True,
                                    Native_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, cases=len(cases), proof=F.A.artifact(file))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('namespace', 'compiler-slots', 'support-source', 'code-source', 'preparation', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
