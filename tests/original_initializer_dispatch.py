"""Map class initialization failures to a verified dispatch without inferring a receiver."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location(
    'initializer', Path(__file__).resolve().parents[1] / 'scripts/original-initializer-dispatch.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class InitializerDispatch(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_4_6_185'
        self.member = dict(name='read', descriptor='()I', owner='demo/Reader', interface=True)
        self.site = dict(label=self.label, opcode=185, constant=6, caller_class=4, class_sha256='class',
                         descriptor='()I', caller_methods=[9], table=20, diagnostic=None,
                         dispatch=dict(interface=True), resolved_method=23)
        self.rows = [dict(receiver=r, target=t, error=0) for r, t in [(1, 17), (2, 17), (3, 19)]]
        self.table = dict(id=20, diagnostic=None, resolved_method=23, interface=True, rows=self.rows)
        self.selection = dict(selected_methods={'9': dict(source_sha256='class', code_sha256='code', class_id=4)},
                              unprovided_diagnostic_symbols=['boom_m17'], selected_dispatch_tables={'20': self.table},
                              selected_dispatch_sites={self.label: self.site}, dispatch_rows_pruned=False)
        self.failure = dict(class_id=8, PC=12, UID=9, depth=3, kind=0xb001)
        outer = dict(class_id=5, PC=40, UID=7, depth=2, kind=0xb001)
        self.op = dict(pc=12, next=17, opcode=185, operand=dict(Interface=dict(constant=6, count=1)))
        method = dict(UID=9, ClassID=4, Code_SHA256='code', origin=dict(sha256='class'))
        loc = dict(original=method, operation=self.op, member=self.member)
        self.stop = dict(verified=True, before_main=False, next_is_original_Java_Code_gap=True,
                         direct_caller_inferred=False, failures=[self.failure, outer],
                         class_failure_locations={'8': loc}, diagnostic=dict(canonical_symbol='boom_m17'),
                         target=dict(UID=17, name='read', descriptor='()I'))
        self.call = dict(caller=9, PC=12, end_PC=17, label=self.label, constant=6, opcode=185,
                         call_RVA=601, adapter_RVA=901, member=deepcopy(self.member))

    def locate(self):
        return M.locate(self.selection, self.stop, [self.call])

    def test_deepest_record_and_inherited_target(self):
        result = self.locate()
        self.assertEqual(result['possible_receivers'], [1, 2])
        self.assertEqual(result['failure'], self.failure)
        self.assertEqual(result['invoke'], self.call)
        self.assertFalse(result['execution_inferred'])

    def test_virtual_call(self):
        label = 'boom_batch_call_4_6_182'
        self.member['interface'] = self.table['interface'] = self.site['dispatch']['interface'] = False
        self.site.update(opcode=182, label=label)
        self.op.update(opcode=182, next=15, operand=dict(Constant=6))
        self.call.update(opcode=182, end_PC=15, label=label, member=deepcopy(self.member))
        self.selection['selected_dispatch_sites'] = {label: self.site}
        self.assertEqual(self.locate()['invoke']['opcode'], 182)

    def test_no_failure(self):
        self.stop['failures'].clear()
        self.assertIsNone(self.locate())

    def test_tied_deepest_records(self):
        self.stop['failures'][1]['depth'] = self.failure['depth']
        self.assertIsNone(self.locate())

    def test_unrelated_target(self):
        self.stop['target']['UID'] = 42
        self.assertIsNone(self.locate())

    def test_not_an_invoke(self):
        self.op['opcode'] = 178
        self.assertIsNone(self.locate())

    def test_wrong_original_pc(self):
        self.failure['PC'] += 1
        self.assertRaises(ValueError, self.locate)

    def test_changed_class_digest(self):
        self.site['class_sha256'] = 'changed'
        self.assertRaises(ValueError, self.locate)

    def test_changed_code_digest(self):
        self.selection['selected_methods']['9']['code_sha256'] = 'changed'
        self.assertRaises(ValueError, self.locate)

    def test_different_linked_member(self):
        self.call['member']['name'] = 'write'
        self.assertRaises(ValueError, self.locate)

    def test_repeated_call(self):
        self.assertRaises(ValueError, M.locate, self.selection, self.stop, [self.call, self.call])

    def test_missing_address(self):
        self.call['call_RVA'] = 0
        self.assertRaises(ValueError, self.locate)

    def test_target_already_selected(self):
        self.selection['selected_methods']['17'] = {}
        self.assertRaises(ValueError, self.locate)

    def test_changed_diagnostic(self):
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m19'
        self.assertRaises(ValueError, self.locate)
