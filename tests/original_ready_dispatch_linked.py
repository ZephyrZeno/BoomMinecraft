"""Exercise a shared invokevirtual table with two independently selected methods."""
import importlib.util
from pathlib import Path
import struct
import unittest

import original_ready_virtual_linked as virtual


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-ready-dispatch-linked.py'
spec = importlib.util.spec_from_file_location('verify_dispatch', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class LinkedDispatch(unittest.TestCase):
    def setUp(self):
        self.case = c = virtual.ReadyVirtual()
        c.setUp()
        c.before['dispatch_rows_pruned'] = c.after['dispatch_rows_pruned'] = False
        c.before['unprovided_diagnostic_symbols'].append('boom_m9')
        c.symbols['boom_m9_body'] = 88
        c.after['selected_methods']['9'] = dict(c.after['selected_methods']['7'],
            class_id=5, source_sha256='child', code_sha256='override')
        c.directory['rows'].append([9, 5, 1, 1, 'boom_m9', None])
        struct.pack_into('<I', c.image.buf, 140, 2)
        struct.pack_into('<4I2Q', c.image.buf, 544, 9, 5, 1, 1, c.image.base + 80, 0)
        base, = c.plan['original_method_roots']
        override = dict(base, ClassID=5, UID=9, Code_SHA256='override', origin=dict(sha256='child'))
        w = dict(label=c.label, caller=6, table=4, PC=10)
        self.plan = dict(c.plan, observed_uid=9, original_method_roots=[override, base],
                         witnesses=[dict(w, UID=9, receivers=[5]), dict(w, UID=7, receivers=[3])],
                         source_only=True, execution_inferred=False, deferred_UIDs=[])

    def verify(self):
        c = self.case
        return M.verify(c.image, c.symbols, c.directory, c.before, c.after, self.plan)

    def test_original_and_override_share_one_table(self):
        result = self.verify()
        self.assertEqual(result['dispatch'], dict(tables=1, sites=1, rows=2))
        self.assertEqual([r['UID'] for r in result['entries']], [7, 9])
        self.assertEqual([r['entry_RVA'] for r in result['entries']], [40, 80])
        self.assertFalse(result['executed'])

    def test_receiver_claim(self):
        self.plan['witnesses'][0]['receivers'] = [3]
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_witness(self):
        self.plan['witnesses'].pop()
        with self.assertRaises(ValueError):
            self.verify()

    def as_interface(self):
        c = self.case
        old, label = c.label, 'boom_batch_call_3_23_185'
        c.symbols[label] = c.symbols.pop(old)
        prefix = M.V.DISPATCH.CONSTRAINT
        c.symbols[prefix + label] = c.symbols.pop(prefix + old)
        for selection in (c.before, c.after):
            site = selection['selected_dispatch_sites'].pop(old)
            site.update(opcode=185, label=label)
            site['dispatch']['interface'] = True
            selection['selected_dispatch_sites'][label] = site
            selection['selected_dispatch_tables']['4']['interface'] = True
        self.plan['invocation_opcode'] = 185
        for witness in self.plan['witnesses']:
            witness['label'] = label

    def string_batch(self):
        c = self.case
        descriptor = '()Ljava/lang/String;'
        self.plan.update(calls=[], dispatch_rows_pruned=False, direct_method_ids=[9, 7],
                         retained_tables=[4], already_selected_targets=[], untouched_targets=[],
                         literal_returns=[])
        self.loads = []
        for state in (c.before, c.after):
            state['selected_dispatch_sites'][c.label]['descriptor'] = descriptor
        for root, index, end in zip(self.plan['original_method_roots'], (300, 3), (3, 2), strict=True):
            uid, cid = root['UID'], root['ClassID']
            c.after['selected_methods'][str(uid)]['descriptor'] = descriptor
            root.update(descriptor=descriptor, Code_length=end + 1)
            self.plan['literal_returns'].append(dict(UID=uid, caller_class=cid, constant=index,
                opcode=19 if end == 3 else 18, utf16=[uid], Code_SHA256=root['Code_SHA256']))
            self.loads.append(dict(caller=uid, class_id=cid, constant=index, utf16=[uid],
                                   PC=0, end_PC=end, emitted_PCs=[0, end]))
        self.loads.reverse()
        self.stop = dict(verified=True, target=self.plan['original_method_roots'][0].copy(),
            original_Context=dict(UID=6, PC=10),
            context_location=dict(
                original=dict(ClassID=3, UID=6, Code_SHA256='caller', origin=dict(sha256='class')),
                operation=dict(pc=10, opcode=182, operand=dict(Constant=23)),
                member=dict(name='value', descriptor=descriptor)))

    def check_strings(self):
        c = self.case
        return M.verify_string_returns(c.image, c.symbols, c.directory, c.before, c.after,
                                       self.stop, self.plan, self.loads)

    def test_string_batch_joins_independent_loads_by_method(self):
        self.string_batch()
        result = self.check_strings()
        self.assertEqual(result['literal_count'], 2)
        self.assertEqual([w['receivers'] for w in result['witnesses']], [[5], [3]])
        self.assertFalse(result['executed'])

    def test_interface_string_batch(self):
        self.string_batch()
        self.as_interface()
        self.stop['context_location']['operation'].update(
            opcode=185, operand=dict(Interface=dict(constant=23)))
        self.assertEqual(self.check_strings()['dispatch']['rows'], 2)

    def test_missing_duplicate_or_unrelated_load(self):
        self.string_batch()
        first, second = self.loads
        for loads in ([first], [first, first], [first, dict(second, caller=11)]):
            self.loads = loads
            with self.subTest(loads=loads), self.assertRaises(ValueError):
                self.check_strings()

    def test_wrong_literal_content_or_trace(self):
        self.string_batch()
        original = self.loads[0]
        for change in (dict(utf16=[9]), dict(class_id=5), dict(constant=4),
                       dict(emitted_PCs=[0, 3]), dict(PC=1), dict(end_PC=3)):
            self.loads[0] = dict(original, **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check_strings()

    def test_wrong_literal_code_or_opcode(self):
        self.string_batch()
        literals = self.plan['literal_returns']
        original = literals[0]
        for change in (dict(Code_SHA256='wrong'), dict(opcode=18), dict(opcode=20)):
            literals[0] = dict(original, **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.check_strings()

    def test_return_site_must_match_observed_context(self):
        self.string_batch()
        self.stop['original_Context']['PC'] += 1
        with self.assertRaises(ValueError):
            self.check_strings()

    def test_wrong_observed_string_receiver(self):
        self.string_batch()
        self.stop['target'] = self.plan['original_method_roots'][1]
        with self.assertRaises(ValueError):
            self.check_strings()

    def test_cannot_claim_other_targets_already_selected(self):
        self.string_batch()
        self.plan['already_selected_targets'] = [9]
        with self.assertRaises(ValueError):
            self.check_strings()

    def test_interface_covers_all_pending_targets(self):
        self.as_interface()
        self.assertEqual(self.verify()['dispatch'], dict(tables=1, sites=1, rows=2))
        self.plan['witnesses'].pop()
        self.plan['original_method_roots'].pop()
        with self.assertRaises(ValueError):
            self.verify()

    def test_virtual_site_cannot_substitute_for_interface(self):
        self.plan['invocation_opcode'] = 185
        with self.assertRaises(ValueError):
            self.verify()

    def test_interface_table_kind(self):
        self.as_interface()
        for selection in (self.case.before, self.case.after):
            selection['selected_dispatch_tables']['4']['interface'] = False
        with self.assertRaises(ValueError):
            self.verify()

    def test_owner_substitution(self):
        self.case.after['selected_methods']['9']['class_id'] = 3
        with self.assertRaises(ValueError):
            self.verify()

    def test_changed_caller(self):
        self.case.after['selected_methods']['6']['code_sha256'] = 'different'
        with self.assertRaises(ValueError):
            self.verify()

    def test_override_body_not_executable(self):
        self.case.symbols['boom_m9_body'] = 680
        with self.assertRaises(ValueError):
            self.verify()

    def test_override_directory_and_dispatch_must_agree(self):
        for offset in (560, 704, 720):
            with self.subTest(offset=offset):
                self.case.image.buf[offset] ^= 1
                with self.assertRaises(ValueError):
                    self.verify()
                self.case.image.buf[offset] ^= 1


if __name__ == '__main__':
    unittest.main()
