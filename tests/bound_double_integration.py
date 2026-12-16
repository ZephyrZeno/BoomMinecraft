"""Join a typed BMH definition to its original calls and its Win64 invokeBasic wrapper."""
import copy
import struct
import unittest
from unittest.mock import patch

import bound_double as bound
import lookup_field_flow_linked as fixtures
import lookup_field_flow_source as fields


PLAN, LINK = fixtures.PLAN, fixtures.LINKED
T = fields.T
API = fixtures.load('lookup-special-double-metadata')
CLASS = fixtures.load('derived-class-runtime-source')
LABEL = 'boom_derived_basic_6_4'
HANDLER = 'boom_mhn_invoke_exact_external'
POOL = 'boom_mhn_invoke_exact_pool'


def definition(raw):
    return dict(verified=True, schema=bound.F.DOUBLE_SCHEMA, raw_class_name=raw.name,
                profile=bound.F.PROFILE, entry_shape=bound.F.entry_shape(raw),
                entry_result_descriptor='D', entry_Code_SHA256='entry', initializer_Code_SHA256='init',
                invoke_declaration=dict(holder=4941, declared_slot=4, declaration_uid=46746),
                classdata_member=dict(method=47111), classdata_constant=9,
                original_initializer_program=[dict(opcode=184, pc=2, operand=dict(Constant=9))])


class BoundDefinition(unittest.TestCase):
    def setUp(self):
        example = fields.FieldTables()
        example.setUp()
        self.ns, self.old, self.bank, self.prep = example.ns, example.old, example.bank, example.prep
        self.ns.update(source_families=['bound_double'], definition_profile=bound.F.PROFILE)
        self.slot = self.ns['slots'][0]
        for item in (self.slot, self.ns['templates'][-1]):
            item['typed_bound_dataflow_source'] = item.pop('ordinary_field_dataflow_source')
            item['definition_profile'] = bound.F.PROFILE
        self.slot['methods'][0].update(bound.BoundCall().methods[0], code_sha256='entry')
        self.slot['methods'][1].update(descriptor='()V', access=8, code_sha256='init')
        self.slot['runtime_class_name'] = 'java.lang.invoke.LambdaForm$BMH/0x0000000000000006'

    def append(self, name=bound.F.BOUND):
        return T.append_bound(self.bank, self.old, self.ns, ['old', name])

    def view(self):
        return T.R.group_view(self.ns, self.prep, 'prep', family='bound_double')

    def test_preserves_prior_slots_and_profile(self):
        before = copy.deepcopy(self.bank)
        model, slots = self.append()
        self.assertEqual(model['template_internal_names'], ['old', bound.F.BOUND])
        self.assertEqual(slots[-1]['first_method_uid'], 20)
        self.assertEqual(self.bank, before)
        self.assertEqual(API.bound_partition(self.view())[0]['slots'], [self.slot])
        with self.assertRaises(ValueError):
            API.partition(self.view())

    def test_rejects_ordinary_owner_or_return(self):
        with self.assertRaises(ValueError):
            self.append('java/lang/invoke/LambdaForm$MH')
        self.slot['methods'][0]['descriptor'] = '()I'
        with self.assertRaises(ValueError):
            self.append()
        with self.assertRaises(ValueError):
            API.bound_partition(self.view())

    def test_unrelated_definition(self):
        self.slot['typed_bound_dataflow_source'] = 'other'
        with self.assertRaises(ValueError):
            self.view()

    def test_class_name_and_both_method_hashes(self):
        source = dict(definition(bound.BoundCall()), class_file=self.slot['class_file'])
        with patch.object(CLASS, 'read', return_value=source), patch.object(CLASS, 'checked', return_value='proof'):
            CLASS._bound_double_pair(self.slot)
            for key in ('entry_Code_SHA256', 'initializer_Code_SHA256', 'raw_class_name', 'schema'):
                with self.subTest(key=key), patch.dict(source, {key: 'different'}), self.assertRaises(ValueError):
                    CLASS._bound_double_pair(self.slot)
            self.slot['runtime_class_name'] = 'java.lang.invoke.LambdaForm$MH/0x0000000000000006'
            with self.assertRaises(ValueError):
                CLASS._bound_double_pair(self.slot)


class OriginalCalls(unittest.TestCase):
    def setUp(self):
        raw = bound.BoundCall()
        self.proof = definition(raw)
        self.slot = dict(type_id=6, methods=[dict(m, id=i) for i, m in enumerate(raw.methods, 20)])
        self.table = dict(canonical_type_ids=dict(bound.SUPPORT.TYPE_IDS), source_epoch=17, namespace_token=91)
        self.site = dict(label=LABEL, constant=4, mode=2, source_opcode=182,
                         invocation_descriptor=raw.call['descriptor'], raw_parameter_type_ids=[4941, 4591],
                         user_parameter_type_ids=[4591], raw_argument_count=2, user_argument_count=1,
                         return_type_id=109943, caller_type_id=6, original_declaration_uid=46746,
                         occurrences=[dict(method_ordinal=0, PC=11, opcode=182)], entry_point=HANDLER)
        self.compiled = dict(definition=dict(runtime_type_id=6), call_sites=[self.site])
        self.review = [dict(method=20, pc=11, symbol=LABEL, offset=32, relative_to_function=32),
                       dict(method=21, pc=2, symbol='boom_m47111', offset=90, relative_to_function=16)]

    def plan(self):
        calls, sites = PLAN.bound_calls(self.proof, [self.slot], [self.compiled], self.review, self.table)
        return dict(slots=1, ordinary_calls=calls, bound_sites=sites)

    def test_two_original_callees(self):
        plan = self.plan()
        self.assertEqual(plan['bound_sites'], [dict(caller=20, pcs=[11], label=LABEL, class_id=6,
                                                   constant=4, arguments=[4591], result=109943, epoch=17, token=91)])
        self.assertEqual([c['body'] for c in plan['ordinary_calls']], ['boom_m20_body', 'boom_m21_body'])
        self.assertTrue({LABEL, HANDLER, POOL, 'boom_m47111'} <= LINK.symbols(plan))

    def test_compiler_cannot_change_signature_or_owner(self):
        for key, value in [('mode', 1), ('caller_type_id', 7), ('user_parameter_type_ids', [4941]),
                           ('return_type_id', 109940), ('original_declaration_uid', 1), ('occurrences', [])]:
            with self.subTest(key=key), patch.dict(self.site, {key: value}), self.assertRaises(ValueError):
                self.plan()
        self.compiled['call_sites'].append(self.site)
        with self.assertRaises(ValueError):
            self.plan()

    def test_original_initializer_and_caller_pc(self):
        with patch.dict(self.proof, classdata_constant=1), self.assertRaises(ValueError):
            self.plan()
        self.review[0]['pc'] = 13
        with self.assertRaises(ValueError):
            self.plan()

    def test_guarded_calls_preserve_source_positions(self):
        prior = dict(role='bound', object='logical', complete_COFF_equal=True)
        policy = dict(projected_sha256='asm', sites=2)
        guarded = dict(prior, raw_object='logical', object='protected', policy=policy,
                       assembly=dict(digest=dict(sha256='asm')))
        plan = dict(self.plan(), verified=True, linked=False, additions=[prior, dict(role='metadata')])
        after = [dict(r, offset=r['offset']+16, relative_to_function=r['relative_to_function']+8)
                 for r in self.review]
        result = LINK.protected_plan(plan, prior, guarded, after, policy)
        self.assertEqual(result['bound_sites'], plan['bound_sites'])
        self.assertEqual(result['ordinary_calls'][0]['offset'], 48)
        with self.assertRaises(ValueError):
            LINK.protected_plan(dict(plan, special_keys=[{}]), prior, guarded, after, policy)
        after[0]['symbol'] = 'boom_m47111'
        with self.assertRaises(ValueError):
            LINK.protected_plan(plan, prior, guarded, after, policy)


class BoundWrapper(unittest.TestCase):
    def setUp(self):
        self.image = fixtures.Image()
        self.image.base = 0x140000000
        self.image.virtual_section = lambda rva, size: dict(flags=0x40000000 if rva >= 2048 else 0x60000000)
        self.symbols = {LABEL: 1000, HANDLER: 500, POOL: 3000}
        self.site = dict(caller=20, pcs=[11], label=LABEL, class_id=6, constant=4, arguments=[4591],
                         result=109943, epoch=17, token=91)
        self.plan = dict(slots=1, bound_sites=[self.site], ordinary_calls=[dict(method=20, pc=11, symbol=LABEL)])
        struct.pack_into('<3si3siBi', self.image.data, 1000, bytes.fromhex('4c8d05'), 2048-1007,
                         bytes.fromhex('4c8d0d'), 3000-1014, 0xe9, 500-1019)
        struct.pack_into('<8I4Q', self.image.data, 2048, 0x4953484D, 1, 64, 2, 1, 109943, 6, 4,
                         self.image.base+2304, 17, 91, 0)
        struct.pack_into('<I', self.image.data, 2304, 4591)

    def check(self):
        LINK.verify_bound_sites(self.image, self.symbols, self.plan)

    def test_wrapper_and_packet(self):
        self.check()

    def test_registers_pointers_jump_and_type_vector(self):
        for at in (1000, 1003, 1007, 1010, 1014, 1015, *range(2048, 2112, 4), 2304):
            with self.subTest(offset=at):
                self.image.data[at] ^= 1
                with self.assertRaises(ValueError):
                    self.check()
                self.image.data[at] ^= 1

    def test_mutable_signature_or_vector(self):
        for mutable in (2048, 2304):
            self.image.virtual_section = lambda rva, size: dict(
                flags=0xc0000000 if rva == mutable else 0x40000000 if rva >= 2048 else 0x60000000)
            with self.subTest(mutable=mutable), self.assertRaises(ValueError):
                self.check()

    def test_empty_vector_requires_null(self):
        self.site['arguments'] = []
        struct.pack_into('<I', self.image.data, 2048+16, 0)
        with self.assertRaises(ValueError):
            self.check()
        struct.pack_into('<Q', self.image.data, 2048+32, 0)
        self.check()

    def test_distinct_source_positions(self):
        self.site['pcs'].append(11)
        with self.assertRaises(ValueError):
            self.check()
        self.site['pcs'] = [12]
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
