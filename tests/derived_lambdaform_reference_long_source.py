"""Check category-2 locals and GC maps against an original captured MH Class.

These are offline source checks, including deliberately invalid Code views.
They do not execute Java, native game Code, or a host implementation of it.
"""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'reference_long_source_tests', ROOT/'scripts/derived-lambdaform-reference-long-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def run(args):
    source = F.A.artifact(args.classfile)
    raw = F.C.I.Source(F.N.checked(source).read_bytes())
    code = raw.code(raw.methods[0])['bytes']
    shape = F.entry_shape(raw)
    assert raw.name == 'java/lang/invoke/LambdaForm$MH'
    assert shape['parameter_descriptors'] == [F.OBJECT, F.OBJECT, 'J']
    assert shape['parameter_local_slots'] == [0, 1, 2]
    assert shape['parameter_slot_count'] == 4
    assert shape['maximum_operand_slots'] == 3
    assert shape['used_parameter_locals'] == [0, 2]
    assert shape['dropped_parameter_locals'] == [1]
    assert shape['entry_result_descriptor'] == F.OBJECT
    load, = [op for op in shape['program'] if op['opcode'] == 32]
    call, = shape['invoke_sites']
    assert call['invocation_descriptor'] == '(J)' + F.OBJECT
    pc, next_pc, call_cp = load['pc'], load['next'], call['constant']
    callmap = next(row for row in shape['expected_reference_maps']
                   if row['pc'] == shape['invoke_PCs'][0])
    assert callmap['local_slots'] == [0, 1, 4]
    assert callmap['operand_values'] == [0]
    assert all(not {2, 3}.intersection(row['local_slots'])
               for row in shape['expected_reference_maps'])
    cases = [dict(case='original_long_head_and_TOP_are_not_roots', verified=True)]

    class CodeView:
        def __init__(self, body=None, patch=None, descriptor=None,
                     member=None, constant_tag=None):
            self.methods = copy.deepcopy(raw.methods)
            self.cp = copy.deepcopy(raw.cp)
            self.body, self.patch = body, patch or {}
            self.call_member = member
            if descriptor is not None:
                self.methods[0]['descriptor'] = descriptor
            if constant_tag is not None:
                self.cp[call_cp] = (constant_tag, self.cp[call_cp][1])

        def __getattr__(self, key):
            return getattr(raw, key)

        def code(self, method):
            ordinal = next(i for i, candidate in enumerate(self.methods)
                           if candidate is method)
            value = copy.deepcopy(raw.code(raw.methods[ordinal]))
            if ordinal == 0:
                if self.body is not None:
                    value['bytes'] = self.body
                value.update(self.patch)
            return value

        def member(self, index):
            if index == call_cp and self.call_member is not None:
                return self.call_member
            return raw.member(index)

    def before_call(replacement):
        return code[:pc] + bytes(replacement) + code[next_pc:]

    def accepted(label, view, check):
        try:
            actual = F.entry_shape(view)
        except ValueError as error:
            raise AssertionError('Rejected valid source: ' + label) from error
        assert check(actual), label
        cases.append(dict(case=label, verified=True))

    def rejected(label, action):
        try:
            action()
        except ValueError as error:
            cases.append(dict(case=label, rejected=True, reason=str(error)))
            return
        raise AssertionError('Accepted invalid or unsupported source: ' + label)

    def roots(value):
        return next(row for row in value['expected_reference_maps']
                    if row['pc'] == value['invoke_PCs'][0])

    for label, body, max_locals, max_stack, expected_roots in [
        ('long_temporary_uses_two_slots', before_call([32, 55, 5, 22, 5]), 7, 3, [0, 1, 4]),
        ('long_store_over_reference_and_old_head', before_call([32, 64, 31]), 5, 3, [0, 4]),
        ('loaded_long_survives_reference_store_to_TOP', before_call([32, 1, 78]), 5, 4, [0, 1, 3, 4]),
        ('loaded_long_survives_int_store_to_TOP', before_call([32, 3, 62]), 5, 4, [0, 1, 4]),
    ]:
        accepted(label, CodeView(body, dict(max_locals=max_locals, max_stack=max_stack)),
                 lambda actual, expected_roots=expected_roots:
                 actual['ordered_call_expressions'] == shape['ordered_call_expressions'] and
                 roots(actual)['local_slots'] == expected_roots and
                 roots(actual)['operand_values'] == [0])

    accepted('reference_parameter_after_long_has_actual_slot_three',
             CodeView(before_call([31]), descriptor='(' + F.OBJECT + 'J' + F.OBJECT + ')' + F.OBJECT),
             lambda actual: actual['parameter_local_slots'] == [0, 1, 3] and
             roots(actual)['local_slots'] == [0, 3, 4] and
             actual['ordered_call_expressions'][0]['arguments'] == [dict(parameter=1)])
    accepted('integer_parameter_is_not_a_reference',
             CodeView(descriptor='(' + F.OBJECT + 'IJ)' + F.OBJECT),
             lambda actual: roots(actual)['local_slots'] == [0, 4])
    mixed_member = dict(raw.member(call_cp), descriptor='(J' + F.OBJECT + ')' + F.OBJECT)
    accepted('logical_operand_indices_differ_from_JVM_stack_slots',
             CodeView(before_call([31, 45]), dict(max_stack=4),
                      descriptor='(' + F.OBJECT + 'J' + F.OBJECT + ')' + F.OBJECT,
                      member=mixed_member),
             lambda actual: roots(actual)['operand_values'] == [0, 2] and
             actual['maximum_operand_slots'] == 4 and
             actual['ordered_call_expressions'][0]['arguments'] ==
             [dict(parameter=1), dict(parameter=3)])
    for value in (0, 1):
        accepted('category2_literal_' + str(value), CodeView(before_call([9 + value])),
                 lambda actual, value=value:
                 actual['ordered_call_expressions'][0]['arguments'] == [dict(long=value)] and
                 actual['maximum_operand_slots'] == 3)
    for result, opcode in [('J', 173), ('I', 172), ('V', 177)]:
        member = dict(raw.member(call_cp), descriptor='(J)' + result)
        accepted('typed_call_and_return_' + result,
                 CodeView(code[:-1] + bytes([opcode]),
                          descriptor='(' + F.OBJECT + F.OBJECT + 'J)' + result,
                          member=member),
                 lambda actual, result=result: actual['entry_result_descriptor'] == result and
                 actual['ordered_call_expressions'][0]['arguments'] == [dict(parameter=2)] and
                 (result == 'V' or
                  actual['expected_reference_maps'][-1]['operand_values'] == []))

    mutations = [
        ('TOP_loaded_as_long', before_call([33])),
        ('long_head_loaded_as_reference', before_call([44])),
        ('TOP_loaded_as_reference', before_call([45])),
        ('reference_loaded_as_long', before_call([31])),
        ('long_loaded_as_integer', before_call([28])),
        ('long_stored_as_reference', before_call([32, 76, 43])),
        ('long_stored_as_integer', before_call([32, 60, 27])),
        ('long_store_missing_tail_slot', before_call([32, 55, 4, 22, 4])),
        ('dup_splits_category2_value', before_call([32, 89])),
        ('TOP_overwrite_invalidates_long_head', before_call([1, 78, 32])),
        ('head_overwrite_invalidates_long_pair', before_call([1, 77, 32])),
        ('overlapping_long_store_invalidates_old_pair', before_call([32, 64, 32])),
        ('uninitialized_long_local', before_call([22, 5])),
        ('local_outside_Code', before_call([22, 255])),
        ('unqualified_branch', bytes([167, 0, 3])),
        ('unqualified_primitive_conversion', before_call([28, 133])),
        ('unqualified_wide_load', before_call([196, 22, 0, 2])),
        ('extra_reference_at_return', code[:-1] + bytes([42, 176])),
        ('early_return_with_trailing_Code', code + bytes([177])),
        ('missing_original_field_and_call', bytes([42, 176])),
        ('invoke_operand_underflow', code[pc:]),
    ]
    for result, opcode in [('int', 172), ('long', 173), ('void', 177)]:
        mutations.append(('wrong_terminal_' + result, code[:-1] + bytes([opcode])))
    for label, body in mutations:
        rejected(label, lambda body=body: F.entry_shape(CodeView(body)))
    for label, patch in [
        ('parameter_pair_truncated', dict(max_locals=3)),
        ('reference_temporary_outside_Code', dict(max_locals=4)),
        ('max_stack_must_count_long_as_two', dict(max_stack=2)),
        ('handlers_require_separate_CFG_qualification',
         dict(handlers=[dict(start=0, end=1, target=1, catch_type=None)])),
    ]:
        rejected(label, lambda patch=patch: F.entry_shape(CodeView(patch=patch)))
    original_member = raw.member(call_cp)
    for label, patch in [
        ('call_long_as_integer', dict(descriptor='(I)' + F.OBJECT)),
        ('call_missing_argument', dict(descriptor='(JJ)' + F.OBJECT)),
        ('call_unknown_owner', dict(owner='java/lang/Object')),
        ('call_wrong_name', dict(name='invokeExact')),
        ('call_is_interface', dict(interface=True)),
    ]:
        rejected(label, lambda patch=patch:
                 F.entry_shape(CodeView(member=dict(original_member, **patch))))
    rejected('wrong_CP_tag', lambda: F.entry_shape(CodeView(constant_tag=11)))
    for primitive in 'ZBCSFD':
        rejected('unqualified_parameter_sort_' + primitive,
                 lambda primitive=primitive: F.signature('(' + F.OBJECT + primitive + ')V'))
        rejected('unqualified_result_sort_' + primitive,
                 lambda primitive=primitive: F.signature('(' + F.OBJECT + ')' + primitive))
    for descriptor in ['()V', '(' + F.OBJECT + ')Q', '(' + F.OBJECT + ')Vgarbage',
                       '(' + F.OBJECT * 32 + ')V']:
        rejected('invalid_signature_' + descriptor,
                 lambda descriptor=descriptor: F.signature(descriptor))
    rejected('Object_int_signature_still_rejects_long',
             lambda: F.BASE.signature('(' + F.OBJECT + 'J)V'))
    rejected('Object_int_Code_contract_still_rejects_long', lambda: F.BASE.entry_shape(raw))

    for descriptor in ['()V', '(J)J', '(' + F.OBJECT + 'IJ)' + F.OBJECT]:
        parameters, result = F.signature(descriptor, allow_zero_user=True)
        assert F.C.P.signature(descriptor) == (parameters, result)
    cases.append(dict(case='valid_exact_signatures', verified=True))
    inputs = [source, F.A.artifact(F.__file__), F.A.artifact(__file__),
              *[F.A.artifact(module.__file__) for module in (F.BASE, F.C.I, F.C.P, F.N)]]
    for pin in inputs:
        F.A.checked(pin)
    out = args.output.resolve()
    assert out.is_relative_to(ROOT/'.boom') and not out.exists()
    out.mkdir(parents=True)
    file = out/'verification.json'
    file.write_text(json.dumps(dict(
        verified=True, case_count=len(cases), cases=cases, original_shape=shape, inputs=inputs,
        logical_operand_and_category2_local_maps_checked=True,
        original_Object_int_contract_unchanged=True,
        Native_or_JVM_executed=False, assembly_execution_verified=False,
        installed_in_actual_game_graph=False, full_game_ready=False), indent=2) + '\n',
        encoding='utf8')
    print(json.dumps(dict(verified=True, cases=len(cases), proof=F.A.artifact(file))), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--classfile', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    run(parser.parse_args())
