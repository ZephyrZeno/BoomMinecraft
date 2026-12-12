"""Replay actual static long-result provenance and reject width/root confusion."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run(args):
    P = load('static_long_original_IO', args.context)
    S = load('static_long_original_source', ROOT/'scripts/derived-lambdaform-static-long-source.py')
    context = P.context()
    capture = P.artifact(args.capture)
    request = P.read(capture)
    raw = S.C.I.Source(P.checked(request['classfile']).read_bytes())
    original = S.checked_code(raw)
    accepted = ['original Code capacities and category2 result']
    rejected = []

    def reject(name, call):
        try:
            call()
        except (ValueError, AssertionError):
            rejected.append(name)
        else:
            raise AssertionError('Accepted ' + name)

    descriptor = raw.methods[0]['descriptor']
    program = list(S.C.I.stream(raw.code(raw.methods[0])['bytes']))
    for result in ('I', 'V', 'F', 'D', 'Z', 'Ljava/lang/Object;'):
        reject('non-long result ' + result,
               lambda result=result: S.entry_parameters(descriptor[:-1] + result))
    for label, change in (
        ('ireturn instead of lreturn', lambda rows: rows[-1].update(opcode=172)),
        ('wrong saved MemberName local', lambda rows: rows[2]['operand'].update(Local=0)),
        ('wrong int load width', lambda rows: rows[4].update(opcode=30)),
        ('missing terminal cast', lambda rows: rows[-3].update(opcode=0)),
        ('nonstatic target', lambda rows: rows[-2].update(opcode=182)),
        ('noncontiguous Code', lambda rows: rows[1].update(pc=2)),
    ):
        rows = copy.deepcopy(program)
        change(rows)
        reject(label, lambda rows=rows: S.entry_shape(descriptor, rows))
    for name, index, field, value in (
        ('long result exceeds stack', 0, 'max_stack', 1),
        ('saved local exceeds locals', 0, 'max_locals', original['member_local']),
        ('entry handler needs separate contract', 0, 'handlers', [{}]),
        ('initializer handler needs separate contract', 1, 'handlers', [{}]),
        ('initializer stack underflow', 1, 'max_stack', 0),
    ):
        codes = [dict(raw.code(method)) for method in raw.methods]
        codes[index][field] = value

        class View:
            methods = raw.methods

            def code(self, method):
                return codes[self.methods.index(method)]

        reject(name, lambda: S.checked_code(View()))
    # Reuse source instructions with a valid category2 argument variant. JVM
    # locals widen, while the logical raw-argv/control population stays fixed.
    code = raw.code(raw.methods[0])['bytes']
    widened_code = (code[:program[2]['pc']] + bytes([58, 4]) +
                    code[program[3]['pc']:program[4]['pc']] + bytes([32, 25, 4]) +
                    code[program[6]['pc']:])
    widened = list(S.C.I.stream(widened_code))
    shape = S.entry_shape(descriptor.replace(';I)', ';J)'), widened)
    assert shape['argument_local_slots'] == [0, 1, 2] and shape['member_local'] == 4
    assert shape['input_reference_locals'] == [0, 1]
    accepted.append('category2 argument and scalar long result remain distinct')
    with S.C.S.base_scope(Path(context['prefix']['base']['batch']),
                          Path(context['prefix']['base']['plan'])):
        sources = S.C.Sources(Path(context['prefix']['base']['batch']),
                              Path(context['prefix']['base']['plan']))
        proof = S.qualify(sources, context['actual_parent_ref'], capture)
        assert proof['static_declaration']['declaration_uid'] == 46748
        assert proof['entry_shape']['result_JVM_slots'] == 2
        assert not proof['compiled'] and not proof['linked'] and not proof['full_game_ready']
        accepted.append('actual original Classfile and native declaration qualification')
        reject('retained int family must reject original long result',
               lambda: S.BASE.qualify(sources, context['actual_parent_ref'], capture))
        out = args.output.resolve()
        assert out.is_relative_to(ROOT/'.boom') and not out.exists()
        out.mkdir(parents=True)
        for field, value in (('definition_flags', 2), ('initialize', 0), ('offset', 1),
                             ('length', request['length'] - 1)):
            changed = dict(request, **{field: value})
            ref = P.save(out/('changed-' + field + '.json'), changed)
            reject('request field no longer matches observation: ' + field,
                   lambda ref=ref: S.qualify(sources, context['actual_parent_ref'], ref))
    proof_ref = P.save(out/'definition-source.json', proof)
    refs = [*proof['inputs'], P.artifact(__file__), P.artifact(args.context)]
    for ref in refs:
        P.checked(ref)
    result = P.save(out/'verification.json', dict(verified=True, accepted=accepted,
        rejected=rejected, definition_source=proof_ref, inputs=refs,
        original_observation_preserved=True, compiled=False, linked=False,
        Native_or_JVM_or_Game_executed=False, full_game_ready=False))
    print(json.dumps(dict(verified=True, accepted=len(accepted), rejected=len(rejected),
                          verification=result)), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('context', 'capture', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    run(parser.parse_args())
