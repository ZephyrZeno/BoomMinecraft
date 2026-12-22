"""Original byte-array view writes must keep the declared caller, PC and native binding."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'bytearray_replay', Path(__file__).resolve().parents[1] / 'scripts/original-bytearray-set-replay.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


class SetterReplay(unittest.TestCase):
    def setUp(self):
        label = 'boom_batch_call_3_9_182'
        self.site = dict(label=label, caller_class=3, original_Class_SHA256='c' * 64, constant=9,
                         callsite_descriptor='([BIS)V', value_descriptor='S', occurrences=[])
        self.methods, self.units = [], []
        self.selection = dict(selected_methods={})
        for i in (17, 18):
            code = f'{i:064x}'
            binding = dict(label=label, caller_class=3, caller_method=i, opcode=182, constant=9,
                           descriptor='([BIS)V', kind='signature_polymorphic_native',
                           implemented=False, resolved_method=22)
            method = dict(UID=i, Class=3, name=f'set{i}', descriptor='([BIS)V', Code_SHA256=code,
                          Class_SHA256='c' * 64, declared_slot=i-17, emitted_PCs=[0, 1, 4],
                          assembly_SHA256='d' * 64, bindings=[binding])
            obj = dict(UID=i, complete_COFF_equal=True, imports=[label],
                       exports=[f'boom_m{i}', f'boom_m{i}_body'],
                       assembly=dict(digest=dict(sha256='d' * 64)))
            self.selection['selected_methods'][str(i)] = V.X._paired_method(method, obj)
            self.site['occurrences'].append(dict(UID=i, ordinal=i-17, BCI=1, Code_SHA256=code))
            self.methods.append(method)
            self.units.append(obj)

    def check(self):
        V._callers([self.site], 22, self.selection, self.methods, self.units)

    def test_shared_entry_and_wire_type(self):
        self.check()
        typed, = V._typed(dict(canonical_types={'S': 8, 'V': 9}), [self.site])
        self.assertEqual((typed['value_type'], typed['result_type']), (8, 9))
        self.assertNotIn('result_type', self.site)

    def test_rejects_wrong_operation_or_native_declaration(self):
        binding = self.methods[1]['bindings'][0]
        for field, change in [('opcode', 185), ('constant', 8), ('descriptor', '([BIJ)V'),
                              ('resolved_method', 23), ('implemented', True), ('caller_method', 17)]:
            before = binding[field]
            binding[field] = change
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check()
            binding[field] = before

    def test_rejects_missing_shared_caller_or_wrong_assembly(self):
        self.units[1]['imports'].clear()
        self.assertRaisesRegex(ValueError, 'machine imports', self.check)
        self.units[1]['imports'].append(self.site['label'])
        self.methods[0]['assembly_SHA256'] = 'a' * 64
        self.assertRaises(ValueError, self.check)

    def test_rejects_missing_or_repeated_instruction(self):
        self.site['occurrences'][1]['BCI'] = 3
        self.assertRaisesRegex(ValueError, 'instruction', self.check)
        self.site['occurrences'][1]['BCI'] = 1
        self.site['occurrences'].append(deepcopy(self.site['occurrences'][1]))
        self.assertRaisesRegex(ValueError, 'repeated', self.check)

    def test_rejects_incomplete_or_extra_binding(self):
        binding = self.methods[1]['bindings'].pop()
        self.assertRaisesRegex(ValueError, 'multiplicity', self.check)
        self.methods[1]['bindings'] = [binding, binding]
        self.assertRaisesRegex(ValueError, 'multiplicity', self.check)
