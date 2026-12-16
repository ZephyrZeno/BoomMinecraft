"""Composition of an intermediate reference with a terminal invokeBasic returning double."""
import unittest
from unittest.mock import patch

import bound_double as bound
import bound_double_integration as integration


ROUTE = bound.ROUTE
REF = ROUTE.TYPED
OBJECT = bound.OBJECT
HOLDER = 'java/lang/invoke/BoundMethodHandle$Species_LL'
LINK = integration.PLAN


class Composition:
    """Synthetic constants and locals intentionally differ from a captured class."""
    name = 'java/lang/invoke/LambdaForm$MH'

    def __init__(self):
        self.methods = [dict(name='invoke', descriptor='(' + OBJECT * 2 + ')D', access=8),
                        dict(name='<clinit>', descriptor='()V', access=8)]
        self.cp = [None, (7,), (7,), (9,), (9,), (10,), (10,)]
        self.members = {
            3: dict(owner=HOLDER, name='argL1', descriptor=OBJECT),
            4: dict(owner=HOLDER, name='argL0', descriptor=OBJECT),
            5: dict(owner=bound.HANDLE, name='invokeBasic', descriptor='(' + OBJECT + ')' + OBJECT,
                    interface=False),
            6: dict(owner=bound.HANDLE, name='invokeBasic', descriptor='(' + OBJECT + ')D', interface=False)}
        self.body = bytes([42, 192, 0, 1, 89, 75, 180, 0, 3, 192, 0, 2, 43, 182, 0, 5, 77,
                           42, 180, 0, 4, 192, 0, 2, 44, 182, 0, 6, 175])
        self.max_stack = 2

    def code(self, method):
        return dict(bytes=self.body, max_locals=3, max_stack=self.max_stack, handlers=[])

    def class_name(self, index):
        return {1: HOLDER, 2: bound.HANDLE}[index]

    def member(self, index):
        return self.members[index]


class CompositionFlow(unittest.TestCase):
    def test_first_result_reaches_second_call(self):
        raw = Composition()
        shape = REF.entry_shape(raw)
        self.assertEqual(ROUTE.family_for_raw(raw), 'reference_double')
        self.assertEqual(ROUTE.proof_schema('reference_double'), REF.schema_for(shape))
        self.assertNotEqual(REF.schema_for(shape), ROUTE.proof_schema('bound_double'))
        self.assertEqual(shape['invoke_PCs'], [13, 25])
        self.assertEqual(shape['field_constants'], [3, 4])
        first, second = shape['ordered_call_expressions']
        self.assertEqual(first['arguments'], [dict(parameter=1)])
        self.assertEqual(second['arguments'], [first])
        self.assertEqual(shape['result_expression'], second)

    def test_reference_is_visible_across_the_second_cast(self):
        maps = {row['pc']: row for row in REF.entry_shape(Composition())['expected_reference_maps']}
        self.assertEqual(maps[16]['operand_values'], [0])
        for pc in (17, 18, 21, 24, 25, 28):
            self.assertEqual(maps[pc]['local_slots'], [0, 1, 2])
        self.assertEqual(maps[25]['operand_values'], [0, 1])
        self.assertEqual(maps[28]['operand_values'], [])

    def test_family_is_not_interchangeable(self):
        raw = Composition()
        with self.assertRaises(ValueError):
            bound.F.entry_shape(raw)
        raw.name = bound.F.BOUND
        with self.assertRaises(ValueError):
            REF.entry_shape(raw)
        raw.name = 'java/lang/invoke/LambdaForm$DMH'
        with self.assertRaises(ValueError):
            ROUTE.family_for_raw(raw)

    def test_wrong_intermediate_type(self):
        for result in ('V', 'D', 'I'):
            raw = Composition()
            raw.members[5]['descriptor'] = '(' + OBJECT + ')' + result
            with self.subTest(result=result), self.assertRaises(ValueError):
                REF.entry_shape(raw)

    def test_rejects_wrong_terminal_type(self):
        for result in (OBJECT, 'I', 'J'):
            raw = Composition()
            raw.members[6]['descriptor'] = '(' + OBJECT + ')' + result
            with self.subTest(result=result), self.assertRaises(ValueError):
                ROUTE.family_for_raw(raw)

    def test_no_discarded_or_duplicated_double(self):
        for tail in ([87, 175], [89, 175], [176], [172], [177]):
            raw = Composition()
            raw.body = raw.body[:-1] + bytes(tail)
            with self.subTest(tail=tail), self.assertRaises(ValueError):
                REF.entry_shape(raw)

    def test_keep_object_int_qualifier(self):
        raw = Composition()
        raw.methods[0]['descriptor'] = '(' + OBJECT * 2 + ')' + OBJECT
        raw.members[6]['descriptor'] = raw.members[5]['descriptor']
        raw.body = raw.body[:-1] + bytes([176])
        shape = REF.entry_shape(raw)
        self.assertEqual(REF.schema_for(shape), REF.SCHEMA)
        self.assertEqual(shape['expected_reference_maps'][-1]['operand_values'], [0])


class CompositionLink(unittest.TestCase):
    def setUp(self):
        raw = Composition()
        self.proof = dict(verified=True, schema=REF.DOUBLE_SCHEMA, raw_class_name=raw.name,
                          profile=REF.PROFILE, entry_shape=REF.entry_shape(raw), entry_result_descriptor='D',
                          entry_Code_SHA256='entry', initializer_Code_SHA256='init',
                          invoke_declaration=dict(holder=4941, declared_slot=4, declaration_uid=46746),
                          classdata_member=dict(method=47111), classdata_constant=9,
                          original_initializer_program=[dict(opcode=184, pc=2, operand=dict(Constant=9))])
        self.slot = dict(type_id=6, methods=[dict(m, id=i) for i, m in enumerate(raw.methods, 20)])
        self.table = dict(canonical_type_ids=dict(bound.SUPPORT.TYPE_IDS), source_epoch=17, namespace_token=91)
        self.compiled = dict(definition=dict(runtime_type_id=6), call_sites=[])
        self.review = []
        for cp, pc, result, offset in ((5, 13, 4591, 50), (6, 25, 109943, 96)):
            label = f'boom_derived_basic_6_{cp}'
            self.compiled['call_sites'].append(dict(
                label=label, constant=cp, mode=2, source_opcode=182, invocation_descriptor=raw.member(cp)['descriptor'],
                raw_parameter_type_ids=[4941, 4591], user_parameter_type_ids=[4591], raw_argument_count=2,
                user_argument_count=1, return_type_id=result, caller_type_id=6, original_declaration_uid=46746,
                occurrences=[dict(method_ordinal=0, PC=pc, opcode=182)], entry_point=integration.HANDLER))
            self.review.append(dict(method=20, pc=pc, symbol=label, offset=offset, relative_to_function=offset))
        self.review.append(dict(method=21, pc=2, symbol='boom_m47111', offset=120, relative_to_function=15))

    def plan(self, family='reference_double'):
        return LINK.bound_calls(self.proof, [self.slot], [self.compiled], self.review, self.table, family=family)

    def test_original_call_order_and_two_signatures(self):
        calls, sites = self.plan()
        self.assertEqual([c['pc'] for c in calls], [13, 25, 2])
        self.assertEqual([(s['constant'], s['result']) for s in sites], [(5, 4591), (6, 109943)])

    def test_wrong_owner_or_schema(self):
        with self.assertRaises(ValueError):
            self.plan('bound_double')
        for key, value in (('schema', bound.F.DOUBLE_SCHEMA), ('raw_class_name', bound.F.BOUND)):
            with self.subTest(key=key), patch.dict(self.proof, {key: value}), self.assertRaises(ValueError):
                self.plan()

    def test_swapping_calls_or_result_types_fails(self):
        first, last = self.compiled['call_sites']
        with patch.dict(first, return_type_id=last['return_type_id']), self.assertRaises(ValueError):
            self.plan()
        self.review[0], self.review[1] = self.review[1], self.review[0]
        with self.assertRaises(ValueError):
            self.plan()

    def test_missing_first_site(self):
        self.compiled['call_sites'].pop(0)
        with self.assertRaises(ValueError):
            self.plan()

    def test_reference_bank_and_frames_use_same_definition(self):
        example = integration.fields.FieldTables()
        example.setUp()
        ns = example.ns
        ns.update(source_families=['reference_double'], definition_profile=REF.PROFILE)
        slot = ns['slots'][0]
        for item in (slot, ns['templates'][-1]):
            item['typed_reference_dataflow_source'] = item.pop('ordinary_field_dataflow_source')
            item['definition_profile'] = REF.PROFILE
        for method, source in zip(slot['methods'], self.slot['methods'], strict=True):
            method.update(source)
        slot['methods'][0]['code_sha256'] = 'entry'
        slot['methods'][1]['code_sha256'] = 'init'
        slot['runtime_class_name'] = 'java.lang.invoke.LambdaForm$MH/0x0000000000000006'
        self.proof['class_file'] = slot['class_file']
        table = integration.T
        model, slots = table.append_reference(example.bank, example.old, ns, ['old', REF.OWNER])
        self.assertEqual(model['template_internal_names'], ['old', REF.OWNER])
        self.assertEqual(slots[-1]['first_method_uid'], 20)
        view = table.R.group_view(ns, example.prep, 'prep', family='reference_double')
        self.assertEqual(integration.API.reference_partition(view)[0]['slots'], [slot])
        with self.assertRaises(ValueError):
            table.append_reference(example.bank, example.old, ns, ['old', bound.F.BOUND])
        with self.assertRaises(ValueError):
            integration.API.bound_partition(view)
        cls = integration.CLASS
        with patch.object(cls, 'read', return_value=self.proof), patch.object(cls, 'checked', return_value='proof'):
            cls._bound_double_pair(slot)
            with patch.dict(slot, typed_bound_dataflow_source='other'), self.assertRaises(ValueError):
                cls._bound_double_pair(slot)
            with patch.dict(self.proof, schema=bound.F.DOUBLE_SCHEMA), self.assertRaises(ValueError):
                cls._bound_double_pair(slot)


if __name__ == '__main__':
    unittest.main()
