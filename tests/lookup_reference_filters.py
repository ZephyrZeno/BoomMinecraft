"""Verify Object-returning filter chains from original bytecode through link planning."""
import unittest
from unittest.mock import patch

import reference_double as reference
from lookup_field_flow_linked import load


EMIT = load('emit-lookup-typed-classes')
FLOW = EMIT.SUPPORT.FLOW
LINK = reference.LINK
TABLES = reference.integration.T
META = reference.integration.API
OBJECT = reference.OBJECT
SOURCE = reference.REF


class Filters:
    """Three unary filters share one method constant but produce separate values."""
    name = SOURCE.OWNER
    holder = 'java/lang/invoke/BoundMethodHandle$Species_LLLL'

    def __init__(self):
        self.methods = [dict(name='invoke', descriptor='(' + OBJECT * 4 + ')' + OBJECT, access=8),
                        dict(name='<clinit>', descriptor='()V', access=8)]
        self.cp = [None, (7,), (7,), (9,), (9,), (9,), (9,), (10,), (10,)]
        self.members = {i: dict(owner=self.holder, name=f'argL{6-i}', descriptor=OBJECT)
                        for i in range(3, 7)}
        for index, count in ((7, 1), (8, 3)):
            self.members[index] = dict(owner=reference.bound.HANDLE, name='invokeBasic', interface=False,
                                       descriptor='(' + OBJECT * count + ')' + OBJECT)
        code = [42, 192, 0, 1, 75]
        for index in range(3):
            code += [42, 180, 0, 3 + index, 192, 0, 2, 43 + index, 182, 0, 7, 58, 4 + index]
        code += [42, 180, 0, 6, 192, 0, 2, 25, 4, 25, 5, 25, 6, 182, 0, 8, 176]
        self.body = bytes(code)

    def class_name(self, index):
        return {1: self.holder, 2: reference.bound.HANDLE}[index]

    def member(self, index):
        return self.members[index]

    def code(self, method):
        return dict(bytes=self.body, max_locals=7, max_stack=4, handlers=[])


class ReferenceFilters(unittest.TestCase):
    def setUp(self):
        raw = self.raw = Filters()
        self.shape = SOURCE.entry_shape(raw)
        self.proof = dict(verified=True, schema=SOURCE.SCHEMA, raw_class_name=raw.name,
                          entry_shape=self.shape, entry_result_descriptor=OBJECT, classdata_constant=9,
                          invoke_declaration=dict(holder=4941, declared_slot=4, declaration_uid=46746),
                          classdata_member=dict(method=47111),
                          original_initializer_program=[dict(opcode=184, pc=2, operand=dict(Constant=9))])
        self.slot = dict(type_id=6, methods=[dict(m, id=i) for i, m in enumerate(raw.methods, 20)])
        self.table = dict(canonical_type_ids=dict(reference.bound.SUPPORT.TYPE_IDS),
                          source_epoch=17, namespace_token=91)
        self.sites = [site for _, _, site in EMIT.PLAN.plan(self.proof, 6, 'source')]
        self.review = [dict(method=20, pc=pc, symbol=f'boom_derived_basic_6_{cp}',
                            offset=offset, relative_to_function=offset-10)
                       for pc, cp, offset in [(13, 7, 50), (26, 7, 88), (39, 7, 131), (57, 8, 157)]]
        self.review.append(dict(method=21, pc=2, symbol='boom_m47111', offset=191, relative_to_function=16))

    def plan(self, family='typed'):
        compiled = dict(definition=dict(runtime_type_id=6), call_sites=self.sites)
        return LINK.bound_calls(self.proof, [self.slot], [compiled], self.review, self.table, family=family)

    def test_route_preserves_filters_and_result(self):
        self.assertEqual(reference.ROUTE.family_for_raw(self.raw), 'typed')
        self.assertIs(EMIT.RESERVE['typed'], FLOW.reserve_typed)
        self.assertEqual(self.shape['invoke_PCs'], [13, 26, 39, 57])
        calls = self.shape['ordered_call_expressions']
        self.assertEqual([x['arguments'] for x in calls[:3]], [[dict(parameter=i)] for i in (1, 2, 3)])
        self.assertEqual(calls[3]['arguments'], calls[:3])
        self.assertEqual(self.shape['result_expression'], calls[3])

    def test_roots_visible_until_the_real_return(self):
        final, ret = self.shape['expected_reference_maps'][-2:]
        self.assertEqual(final['local_slots'], list(range(7)))
        self.assertEqual(final['operand_values'], [0, 1, 2, 3])
        self.assertEqual(ret['operand_values'], [0])

    def test_four_calls_two_wrappers_one_initializer(self):
        calls, sites = self.plan()
        self.assertEqual([c['pc'] for c in calls], [13, 26, 39, 57, 2])
        self.assertEqual([s['pcs'] for s in sites], [[13, 26, 39], [57]])
        self.assertEqual([s['arguments'] for s in sites], [[4591], [4591] * 3])
        self.assertEqual([s['result'] for s in sites], [4591, 4591])

    def test_missing_middle_occurrence(self):
        self.sites[0]['occurrences'].pop(1)
        with self.assertRaises(ValueError):
            self.plan()

    def test_exchanged_filter_calls(self):
        self.review[0], self.review[1] = self.review[1], self.review[0]
        with self.assertRaises(ValueError):
            self.plan()

    def test_wrong_final_vector(self):
        self.sites[1]['user_parameter_type_ids'][1] = 109940
        with self.assertRaises(ValueError):
            self.plan()

    def test_unrelated_families(self):
        for family in ('bound_double', 'reference_double', 'field', 'special'):
            with self.subTest(family=family), self.assertRaises(ValueError):
                self.plan(family)

    def test_wrong_source_identity(self):
        for key, value in [('schema', SOURCE.DOUBLE_SCHEMA), ('raw_class_name', reference.bound.F.BOUND),
                           ('entry_result_descriptor', 'I')]:
            with self.subTest(key=key), patch.dict(self.proof, {key: value}), self.assertRaises(ValueError):
                self.plan()

    def test_reject_hidden_wide_intermediate(self):
        for descriptor in ('(D)' + OBJECT, '(' + OBJECT + ')J', '()D'):
            with self.subTest(descriptor=descriptor), patch.dict(
                    self.shape['invoke_sites'][0], invocation_descriptor=descriptor), self.assertRaises(ValueError):
                FLOW.check_typed_definition('typed', self.proof)

    def test_entry_receiver_and_profile(self):
        self.assertEqual(FLOW.typed_signature('typed', '(' + OBJECT + 'I)V'), ([OBJECT, 'I'], 'V'))
        for descriptor in ('()V', '(I)I', '(' + OBJECT + 'D)V', '(' + OBJECT + ')D'):
            with self.subTest(descriptor=descriptor), self.assertRaises(ValueError):
                FLOW.typed_signature('typed', descriptor)

    def test_bank_and_stack_metadata_use_same_class(self):
        example = reference.integration.fields.FieldTables()
        example.setUp()
        ns = example.ns
        ns.update(source_families=['typed'], definition_profile=SOURCE.PROFILE)
        slot = ns['slots'][0]
        for item in (slot, ns['templates'][-1]):
            item['typed_reference_dataflow_source'] = item.pop('ordinary_field_dataflow_source')
            item['definition_profile'] = SOURCE.PROFILE
        for method, source in zip(slot['methods'], self.slot['methods'], strict=True):
            method.update(source)
        model, rows = TABLES.append_typed(example.bank, example.old, ns, ['old', SOURCE.OWNER])
        self.assertEqual(model['template_internal_names'], ['old', SOURCE.OWNER])
        self.assertEqual(rows[-1]['first_method_uid'], 20)
        view = TABLES.R.group_view(ns, example.prep, 'prep', family='typed')
        self.assertEqual(META.typed_partition(view)[0]['slots'], [slot])
        with self.assertRaises(ValueError):
            META.reference_partition(view)
        with patch.dict(slot['methods'][0], descriptor='(' + OBJECT + ')D'), self.assertRaises(ValueError):
            TABLES.append_typed(example.bank, example.old, ns, ['old', SOURCE.OWNER])


if __name__ == '__main__':
    unittest.main()
