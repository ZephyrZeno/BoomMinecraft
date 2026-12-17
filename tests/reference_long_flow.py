"""Exercise the MH reference-to-long path from bytecode through typed link planning."""
import copy
import unittest
from unittest.mock import patch

import reference_double as reference
from lookup_field_flow_linked import load


EMIT = load('emit-lookup-typed-classes')
FLOW = EMIT.SUPPORT.FLOW
REVIEW = load('lookup-typed-call-review')
LONG = FLOW.ROUTE.F
OBJECT = LONG.OBJECT


def composition():
    raw = reference.Composition()
    raw.methods[0]['descriptor'] = '(' + OBJECT * 2 + ')J'
    raw.members[6]['descriptor'] = '(' + OBJECT + ')J'
    raw.body = raw.body[:-1] + bytes([173])
    return raw


class LongComposition(unittest.TestCase):
    def setUp(self):
        self.raw = composition()
        self.shape = LONG.entry_shape(self.raw)
        self.proof = dict(verified=True, raw_class_name=self.raw.name, schema=LONG.SCHEMA,
                          entry_shape=self.shape, entry_result_descriptor='J',
                          long_values_are_GC_references=False, category2_slots_source_checked=True,
                          invoke_declaration=dict(holder=4941, declared_slot=4, declaration_uid=46746),
                          classdata_member=dict(method=47111), classdata_constant=9,
                          original_initializer_program=[dict(pc=2, opcode=184, operand=dict(Constant=9))])

    def test_reference_result_reaches_long_call(self):
        self.assertEqual(FLOW.ROUTE.family_for_raw(self.raw), 'long')
        self.assertIs(EMIT.RESERVE['long'], FLOW.reserve_long)
        self.assertIs(FLOW.check_typed_definition('long', self.proof), self.shape)
        first, last = self.shape['ordered_call_expressions']
        self.assertEqual(last['arguments'], [first])
        self.assertEqual(self.shape['result_expression'], last)
        self.assertEqual(self.shape['invoke_PCs'], [13, 25])
        self.assertEqual(self.shape['return_PC'], 28)

    def test_intermediate_root_and_long_return(self):
        maps = copy.deepcopy(self.shape['expected_reference_maps'])
        entry = dict(self.raw.methods[0], reference_maps=maps)
        REVIEW.check_mh_long_maps(self.shape, entry)
        self.assertEqual(maps[-2], dict(pc=25, local_slots=[0, 1, 2], operand_values=[0, 1]))
        self.assertEqual(maps[-1], dict(pc=28, local_slots=[0, 1, 2], operand_values=[]))
        for index, patch_row in ((-2, dict(local_slots=[0, 1])), (-2, dict(operand_values=[0])),
                                 (-1, dict(operand_values=[0])), (-1, dict(pc=27))):
            with self.subTest(change=patch_row), patch.dict(maps[index], patch_row), self.assertRaises(ValueError):
                REVIEW.check_mh_long_maps(self.shape, entry)
        maps.pop(1)
        self.assertRaises(ValueError, REVIEW.check_mh_long_maps, self.shape, entry)

    def test_exact_owner_and_slot_evidence(self):
        for change in (dict(raw_class_name=FLOW.ROUTE.BOUND.BOUND), dict(category2_slots_source_checked=False),
                       dict(long_values_are_GC_references=True)):
            with patch.dict(self.proof, change):
                self.assertRaises(ValueError, FLOW.check_typed_definition, 'long', self.proof)
                self.assertRaises(ValueError, EMIT.PLAN.plan, self.proof, 6, 'proof')
        with patch.dict(self.shape, category2_TOP_loads_forbidden=False):
            self.assertRaises(ValueError, FLOW.check_typed_definition, 'long', self.proof)

    def test_other_families_are_distinct(self):
        for family in ('bound_long', 'reference_double', 'typed'):
            with self.subTest(family=family), self.assertRaises(ValueError):
                FLOW.check_typed_definition(family, self.proof)
        with patch.dict(self.proof, schema=FLOW.ROUTE.BOUND.LONG_SCHEMA):
            self.assertRaises(ValueError, FLOW.check_typed_definition, 'long', self.proof)
        self.assertRaises(ValueError, FLOW.typed_signature, 'long', '(J)J')
        self.assertRaises(ValueError, FLOW.typed_signature, 'long', '(' + OBJECT + ')D')

    def test_long_arguments_keep_the_original_width(self):
        signature = '(' + OBJECT + 'J)J'
        self.assertEqual(FLOW.typed_signature('long', signature), ([OBJECT, 'J'], 'J'))
        with patch.dict(self.shape['invoke_sites'][1], invocation_descriptor=signature):
            site = EMIT.PLAN.plan(self.proof, 6, 'proof')[1][2]
            self.assertEqual(site['raw_parameter_type_ids'], [4941, 4591, 109941])
            self.assertEqual(site['raw_argument_count'], 3)
            self.assertEqual(site['return_type_id'], 109941)

    def test_invalid_return_and_incompatible_first_call(self):
        for tail in (172, 175, 176, 177):
            raw = composition()
            raw.body = raw.body[:-1] + bytes([tail])
            self.assertRaises(ValueError, LONG.entry_shape, raw)
        self.raw.members[5]['descriptor'] = '(' + OBJECT + ')J'
        self.assertRaises(ValueError, LONG.entry_shape, self.raw)

    def test_two_distinct_calls_and_one_initializer(self):
        fix = reference.CompositionLink()
        fix.setUp()
        fix.proof = self.proof
        fix.slot['methods'][0].update(self.raw.methods[0])
        fix.table['canonical_type_ids']['J'] = 109941
        sites = [row[2] for row in EMIT.PLAN.plan(self.proof, 6, 'proof')]
        fix.compiled['call_sites'] = sites
        calls, linked = fix.plan('long')
        self.assertEqual([row['pc'] for row in calls], [13, 25, 2])
        self.assertEqual([row['result'] for row in linked], [4591, 109941])
        for row, change in ((sites[0], dict(return_type_id=109941)), (sites[1], dict(return_type_id=4591)),
                            (fix.table['canonical_type_ids'], dict(J=109943)), (fix.review[1], dict(pc=13))):
            with patch.dict(row, change), self.assertRaises(ValueError):
                fix.plan('long')

    def test_raw_site_review_with_an_mh_reader(self):
        api = load('derived-lambdaform-reference-long-integration-source')
        sites = [row[2] for row in EMIT.PLAN.plan(self.proof, 6, 'proof')]
        carrier = dict(slots=[dict(definition=dict(runtime_type_id=6), call_sites=sites)])
        ids = dict(Object=4591, I=109940, J=109941, D=109943, V=109944)
        sorts = bytearray(109945)
        for key, value in ((4591, 1), (4941, 1), (6, 1), (109940, 6), (109941, 7),
                           (109943, 9), (109944, 10)):
            sorts[key] = value
        namespace = dict(slots=[dict(type_id=6)], type_capacity=len(sorts))
        pool = dict(type_capacity=len(sorts), canonical_type_ids=ids, source_epoch=23, namespace_token=7)
        blocks = []
        for cp, result in ((5, 4591), (6, 109941)):
            vector = f'boom_derived_sigpoly_types_6_{cp}'
            blocks.append(f'boom_derived_sigpoly_site_6_{cp} DWORD 04953484Dh,1,64,2\n'
                          f' DWORD 1,{result},6,{cp}\n QWORD OFFSET {vector}\n QWORD 23,7,0\n'
                          f'{vector} DWORD 4591\n')
        args = (self.shape, carrier, namespace, pool, sorts, ''.join(blocks))
        with patch.dict(api._review_sites.__globals__, original=lambda ns: (self.proof, self.raw)):
            rows = api.review_sites(*args)
            self.assertEqual([(r['CP'], r['result']) for r in rows], [(5, 4591), (6, 109941)])
            sorts[109941] = 1
            with self.assertRaises(ValueError):
                api.review_sites(*args)

    def test_template_and_metadata_use_the_same_mh_owner(self):
        fixture = reference.integration.fields.FieldTables()
        fixture.setUp()
        ns = fixture.ns
        ns.update(source_families=['long'], definition_profile=LONG.PROFILE)
        slot = ns['slots'][0]
        for item in (slot, ns['templates'][-1]):
            item['typed_reference_dataflow_source'] = item.pop('ordinary_field_dataflow_source')
            item['definition_profile'] = LONG.PROFILE
        for method, source in zip(slot['methods'], self.raw.methods, strict=True):
            method.update(source)
        table = reference.integration.T
        model, records = table.append_long(fixture.bank, fixture.old, ns, ['old', self.raw.name])
        self.assertEqual(model['template_internal_names'], ['old', self.raw.name])
        self.assertEqual(records[-1]['first_method_uid'], 20)
        view = table.R.group_view(ns, fixture.prep, 'prep', family='long')
        self.assertEqual(reference.integration.API.long_partition(view)[0]['slots'], [slot])
        self.assertRaises(ValueError, reference.integration.API.bound_long_partition, view)
        self.assertRaises(ValueError, table.append_long, fixture.bank, fixture.old, ns,
                          ['old', FLOW.ROUTE.BOUND.BOUND])


if __name__ == '__main__':
    unittest.main()
