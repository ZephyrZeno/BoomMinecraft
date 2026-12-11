"""Replay exact-int reference flow and typed GC maps from original class bytes."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('int_reference_source_test', 'derived-reference-lambdaform-int-source.py')
S = load('int_reference_types_test', 'derived-reference-lambdaform-int-support-source.py')
V = load('int_reference_void_regression', 'derived-reference-lambdaform-void-source.py')


def run(args):
    source_ref = F.A.artifact(args.source)
    source = F.N.read(source_ref)
    proof = F.N.read(source['definition_source'])
    ns = F.N.read(source['namespace'])
    blob = F.A.checked(proof['class_file']).read_bytes()
    raw = F.C.I.Source(blob)
    shape = F.entry_shape(raw)
    assert shape == proof['entry_shape'] and proof['entry_result_descriptor'] == 'I'
    assert not proof['int_result_is_GC_reference'] and not proof['synthetic_reference_result']
    assert shape['expected_reference_maps'][-1]['operand_values'] == []
    assert len(shape['ordered_call_expressions']) == len(shape['invoke_PCs'])
    sites = {row['constant']: row for row in shape['invoke_sites']}
    result_cp = shape['result_expression']['invoke_constant']
    assert sites[result_cp]['invocation_descriptor'].endswith(')I')
    assert any(effect in shape['result_expression']['arguments']
               for effect in shape['ordered_call_expressions'][:-1])
    assert sorted(shape['used_parameter_locals'] + shape['dropped_parameter_locals']) == list(range(shape['parameter_count']))
    inputs = [source_ref, source['namespace'], source['definition_source'], source['capture'],
              proof['class_file'], *[F.A.artifact(m.__file__) for m in (F, S, V)], F.A.artifact(__file__)]
    rejected, accepted = [], []

    def reject(label, body):
        try:
            body()
        except ValueError:
            rejected.append(label)
            return
        raise AssertionError('Accepted invalid case: ' + label)

    class CodeView:
        def __init__(self, body=None, patch=None):
            self.body, self.patch = body, patch or {}

        def __getattr__(self, key):
            return getattr(raw, key)

        def code(self, method):
            result = copy.deepcopy(raw.code(method))
            if method is raw.methods[0]:
                if self.body is not None:
                    result['bytes'] = self.body
                result.update(self.patch)
            return result

    code = raw.code(raw.methods[0])['bytes']
    assert code[-1] == 172
    # The same result can travel through an int local, including a slot that
    # previously held an Object. No PC/sequence or parameter-position profile.
    for label, tail, local in [('short_int_local', bytes([60, 27, 172]), 1),
                               ('wide_index_int_local', bytes([54, 5, 21, 5, 172]), 5)]:
        variant = F.entry_shape(CodeView(code[:-1] + tail, dict(max_locals=max(6, raw.code(raw.methods[0])['max_locals']))))
        assert variant['result_expression'] == shape['result_expression']
        assert variant['ordered_call_expressions'] == shape['ordered_call_expressions']
        assert local not in variant['expected_reference_maps'][-1]['local_slots']
        assert variant['expected_reference_maps'][-1]['operand_values'] == []
        accepted.append(label)
    reject('int stored with astore', lambda: F.entry_shape(CodeView(code[:-1] + bytes([76, 43, 172]))))
    reject('int local read as Object', lambda: F.entry_shape(CodeView(code[:-1] + bytes([60, 43, 172]))))
    reject('Object returned as int', lambda: F.entry_shape(CodeView(code[:-1] + bytes([60, 42, 172]))))
    reject('int returned as Object', lambda: F.entry_shape(CodeView(code[:-1] + bytes([176]))))
    reject('int discarded by void return', lambda: F.entry_shape(CodeView(code[:-1] + bytes([177]))))
    first_cast = next(op for op in shape['program'] if op['opcode'] == 192)
    reject('checkcast of int', lambda: F.entry_shape(CodeView(code[:-1] +
           bytes([192]) + first_cast['operand']['Constant'].to_bytes(2, 'big') + bytes([172]))))
    for label, patch in [('insufficient locals', dict(max_locals=shape['parameter_count'] - 1)),
                         ('insufficient stack', dict(max_stack=0)),
                         ('handlers require CFG qualification', dict(handlers=[dict(start=0, end=1, target=1, catch_type=None)]))]:
        reject(label, lambda patch=patch: F.entry_shape(CodeView(patch=patch)))
    for label, tail in [('stack underflow', bytes([172])), ('unsupported branch', bytes([167, 0, 3]))]:
        reject(label, lambda tail=tail: F.entry_shape(CodeView(tail)))
    for result in ['Z', 'B', 'C', 'S', 'J', 'F', 'D', 'V', 'Ljava/lang/String;']:
        reject('nonexact result ' + result, lambda result=result: F.object_parameters('(Ljava/lang/Object;)' + result))
    for descriptor in ['()I', '(I)I', '(Ljava/lang/Object;)Igarbage', '(' + 'Ljava/lang/Object;' * 32 + ')I']:
        reject('invalid entry descriptor ' + descriptor, lambda descriptor=descriptor: F.object_parameters(descriptor))
    assert F.object_parameters('()I', allow_zero_user=True) == 0
    reject('old Object rule accepts int', lambda: F.BASE.entry_shape(raw))
    reject('old void rule accepts int', lambda: V.entry_shape(raw))

    regressions = []
    for path in args.regression_source:
        ref = F.A.artifact(path)
        previous = F.N.read(ref)
        definition = F.N.read(previous['definition_source'])
        old = F.C.I.Source(F.A.checked(definition['class_file']).read_bytes())
        rule = V if old.methods[0]['descriptor'].endswith(')V') else F.BASE
        previous_shape = rule.entry_shape(old)
        assert previous_shape == definition['entry_shape']
        reject('int contract rejects prior ' + old.methods[0]['descriptor'], lambda old=old: F.entry_shape(old))
        regressions.append(dict(source=ref, class_file=definition['class_file'], unchanged_previous_shape=True))
        inputs += [ref, previous['definition_source'], definition['class_file']]

    canonical = S.check_current_types(F.A.checked(source['current_BSPC_Source']).read_text('utf8'),
                                      source['previous_dimensions']['type_capacity'])
    assert canonical == source['current_canonical_types'] and canonical['exact_int_sort'] == 6
    pool = F.A.checked(source['current_BSPC_Source']).read_text('utf8')
    reject('foreign BSPC capacity', lambda: S.check_current_types(pool, ns['type_capacity']))
    corrupt = pool.replace(',109940,', ',109936,', 1)
    assert corrupt != pool
    reject('int aliases boolean BSPC identity', lambda: S.check_current_types(corrupt, canonical['type_capacity']))
    prefix = F.N.read(ns['base_prefix'])
    with F.C.S.base_scope(Path(prefix['base']['batch']), Path(prefix['base']['plan'])):
        sources = F.C.Sources(Path(prefix['base']['batch']), Path(prefix['base']['plan']))
        assert F.qualify(sources, source['actual_parent'], source['capture']) == proof
        replay = F.reserve(sources, source['actual_parent'], ns['old_namespace'], source['capture'],
                           source['definition_source'], source['metadata_view'], capacity=len(ns['slots']))
        assert replay == ns
    before = F.N.read(ns['old_namespace'])
    assert ns['all_named_additions'] == before['all_named_additions'] and ns['all_slots'][:-len(ns['slots'])] == before['all_slots']
    inputs += [ns['old_namespace'], source['metadata_view'], ns['base_prefix'], source['current_BSPC_Source'], *proof['inputs']]
    for ref in inputs:
        F.A.checked(ref)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT / '.boom') and not out.exists()
    out.mkdir(parents=True)
    target = out / 'verification.json'
    target.write_text(json.dumps(dict(verified=True, source=source_ref, rejected=rejected, accepted=accepted,
        regressions=regressions, typed_integer_locals_not_GC_roots=True, original_int_result_expression_preserved=True,
        complete_mixed_namespace_replay_equal=True, current_canonical_int_sort_checked=True,
        inputs=inputs, inputs_before_after_equal=True, Native_or_JVM_executed=False, full_game_ready=False), indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(verified=True, rejected=len(rejected), accepted=len(accepted), regressions=len(regressions),
                          receipt=F.A.artifact(target))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--regression-source', type=Path, nargs='*', default=[])
    run(parser.parse_args())
