"""Source and linked identity of an original reference constructor callback."""
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load


L = load('original-constructor-factory-linked')


class ConstructorSite(unittest.TestCase):
    def setUp(self):
        method = dict(name='a', descriptor='()V')
        code = b'\xba\x00\x07\x00\x00\x57' * 2 + b'\xb1'
        self.host = dict(method_ids=[12], id=4, origin=dict(sha256='host'))
        self.raw = SimpleNamespace(methods=[method], code=lambda m: dict(bytes=code))
        self.selected = dict(method, class_id=4, code_sha256=sha256(code).hexdigest(), source_sha256='host')
        self.sites = [dict(PC=0, end_PC=5), dict(PC=6, end_PC=11)]

    def trace(self, cp=7):
        return L._trace(self.host, self.raw, 12, self.sites, cp, self.selected)

    def test_all_instruction_boundaries(self):
        trace = self.trace()
        self.assertEqual(trace['emitted_PCs'], [0, 5, 6, 11, 12])
        self.assertEqual(trace['sites'], self.sites)

    def test_rejects_wrong_constant_or_partial_trace(self):
        self.assertRaisesRegex(ValueError, 'trace', self.trace, 8)
        self.sites.pop()
        self.assertRaisesRegex(ValueError, 'trace', self.trace)

    def test_end_pc_is_the_next_instruction(self):
        self.sites[-1]['end_PC'] += 1
        self.assertRaisesRegex(ValueError, 'trace', self.trace)

    def test_wrong_class_or_code(self):
        for key in ['code_sha256', 'source_sha256', 'name', 'descriptor', 'class_id']:
            original = self.selected[key]
            self.selected[key] = 'other'
            with self.subTest(key=key):
                self.assertRaisesRegex(ValueError, 'selected', self.trace)
            self.selected[key] = original


class StaticHelperSite(unittest.TestCase):
    def setUp(self):
        self.site = dict(class_id=8, UID=31, PC=0, depth=3, kind=0xb001)
        self.original = dict(ClassID=4, UID=31, access=0x100a, name='b', already_selected_Code=True)
        self.op = dict(pc=0, next=5, opcode=186, operand=dict(Constant=7))
        caller = dict(original=self.original, operation=self.op)
        f = L.ROUTE.CAPTURED.CTOR.F
        plan = dict(rule=f.PUBLIC_INT_FUNCTION_RULE, captures=[], constant=7,
                    interface=dict(name='java/util/function/IntFunction'), sam_name='apply',
                    sam_result=f.OBJECT, sam_descriptor='(I)' + f.OBJECT, sam_arguments=['I'],
                    instantiated_arguments=['I'], implementation_arguments=['I'], implementation_member=dict(access=1),
                    implementation=dict(descriptor='(I)V'), instantiated_result='Ljava/util/List;')
        self.stop = dict(site=self.site, original_Context=dict(depth=0), contract=plan, caller=caller,
                         failures=[dict(self.site)], class_failure_locations={'8': caller},
                         initializer_chain=[], implementation_observed=False)

    def test_static_method_can_act_for_a_different_initializer(self):
        self.assertTrue(L.ROUTE.helper_site(self.stop, 4))
        self.stop['class_failure_locations'] = {8: self.stop['caller']}
        self.assertTrue(L.ROUTE.helper_site(self.stop, 4))
        self.assertFalse(L.ROUTE.helper_site(self.stop, 8))

    def test_helper_requires_selected_static_caller(self):
        for mutation in [dict(UID=99), dict(ClassID=99), dict(name='<clinit>'), dict(access=1),
                         dict(already_selected_Code=False)]:
            with patch.dict(self.original, mutation):
                self.assertRaises(ValueError, L.ROUTE.helper_site, self.stop, 4)

    def test_helper_requires_exact_original_instruction(self):
        for mutation in [dict(pc=8), dict(next=1), dict(opcode=182), dict(operand=dict(Constant=10))]:
            with patch.dict(self.op, mutation):
                self.assertRaises(ValueError, L.ROUTE.helper_site, self.stop, 4)

    def test_ambiguous_or_changed_failure_is_rejected(self):
        for mutation in [dict(class_failure_locations={}), dict(initializer_chain=[8]),
                         dict(initializer_callback={}), dict(implementation_observed=True),
                         dict(failures=[self.site, dict(self.site, class_id=5)])]:
            with patch.dict(self.stop, mutation):
                self.assertRaises(ValueError, L.ROUTE.helper_site, self.stop, 4)


class ConstructorInitializer(unittest.TestCase):
    def setUp(self):
        caller = dict(name='a', UID=12, ClassID=4, access=0x100a, Code_SHA256='original')
        op = dict(name='<clinit>', descriptor='()V', pc=19, method=11)
        info = dict(type_id=6, label='outer', implementation=12, execution_inferred=False, initializer=op)
        target = dict(class_id=4, access=0x100a, method=12, code_sha256='original')
        contract = dict(implementation_member=target, source_instruction=dict(op), captures=[],
                        binding_label='outer', host=dict(class_id=4), implementation=dict(reference_kind=6))
        self.stop = dict(caller=dict(original=caller), initializer_callback=info)
        self.record = dict(type_id=6, contract=contract, methods=[dict(id=i) for i in (22, 23, 24)],
                           object_constructor=dict(method=2))
        self.ns = dict(all_normal_additions=[self.record])

    def test_generated_and_original_targets_are_distinct(self):
        self.assertIs(L._initializer(self.stop, self.ns), self.record)
        self.assertEqual(L._targets(self.record), [[22, 'boom_m2'], [23, 'boom_m22'], [24, 'boom_m12']])
        self.record['methods'][-1]['id'] = 12
        self.assertRaisesRegex(ValueError, 'Aliased', L._targets, self.record)

    def test_direct_initializer_has_no_wrapper(self):
        self.stop['caller']['original'].update(name='<clinit>', descriptor='()V', access=8)
        self.assertRaisesRegex(ValueError, 'direct', L._initializer, self.stop, self.ns)
        self.stop.pop('initializer_callback')
        self.assertIsNone(L._initializer(self.stop, self.ns))

    def test_missing_or_ambiguous_enclosing_callback(self):
        for rows in ([], [self.record, self.record]):
            self.ns['all_normal_additions'] = rows
            self.assertRaisesRegex(ValueError, 'Ambiguous', L._initializer, self.stop, self.ns)

    def test_changed_original_or_source_instruction(self):
        plan = self.record['contract']
        for obj, key in [('source_instruction', 'pc'), ('implementation_member', 'code_sha256'),
                         ('implementation_member', 'method'), ('host', 'class_id')]:
            with self.subTest(obj=obj, key=key), patch.dict(plan[obj], {key: 99}):
                self.assertRaisesRegex(ValueError, 'Different', L._initializer, self.stop, self.ns)

    def test_mismatched_constructor_address(self):
        blob = b'generated'
        self.record['class_file'] = dict(digest=dict(sha256=sha256(blob).hexdigest()))
        plan = dict(symbols=[], outer=None, enclosing=None, traces=[])
        image = SimpleNamespace(frames=[], frame_starts=[])
        edge = dict(caller=24, call_RVA=30, callee='boom_m12')
        report = dict(edges=[edge], calls=[])
        abi = dict(method=24, constructor_call_RVA=30, constructor=12)
        args = image, {}, plan, {}, {}, self.record, blob, {}, {}
        with patch.object(L.ENTRY, 'instance_entry', return_value='jump'), \
                patch.object(L.CALLBACK, 'verify', return_value=report), \
                patch.object(L.ABI, 'verify', return_value=abi):
            self.assertFalse(L.verify(*args)['execution_inferred'])
            edge['call_RVA'] += 1
            self.assertRaisesRegex(ValueError, 'disagree', L.verify, *args)
