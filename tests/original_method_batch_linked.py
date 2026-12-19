"""Mutation tests for the join between the selected Code and the linked instance batch."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'batch_linked', Path(__file__).resolve().parents[1] / 'scripts/original-method-batch-linked.py')
batch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch)


class MethodSource(unittest.TestCase):
    def setUp(self):
        code = '2ab60007b1'
        digest = sha256(bytes.fromhex(code)).hexdigest()
        self.ranges = [dict(start=0, end=4, target=4, catch_type=None),
                       dict(start=1, end=4, target=4, catch_type='java/lang/Throwable')]
        self.method = dict(UID=4, Class=3, access=1, name='insert', descriptor='()V', Class_SHA256='source',
                           Code_SHA256=digest, Code_hex=code, emitted_PCs=[0, 1, 4], original_handlers=self.ranges)
        self.selected = {'4': dict(class_id=3, name='insert', descriptor='()V', source_sha256='source',
                                   code_sha256=digest)}
        self.call = dict(caller=4, PC=1, end_PC=4, opcode=182, constant=7)
        self.handlers = [dict(UID=4, handlers=deepcopy(self.ranges))]

    def check(self):
        return batch.check_source([self.method], {'4': [self.call]}, self.selected, self.handlers)

    def test_matching_instance(self):
        self.assertEqual(self.check(), [4])

    def test_empty_handler_inventory(self):
        self.ranges.clear()
        self.handlers.clear()
        self.assertEqual(self.check(), [4])

    def test_code_identity(self):
        for key, value in [('Class', 5), ('Class_SHA256', 'other'), ('Code_hex', 'b1'), ('access', 8),
                           ('name', '<init>'), ('descriptor', '(I)V'), ('emitted_PCs', [1, 4])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                batch.check_source([dict(self.method, **{key: value})], {'4': [self.call]}, self.selected, self.handlers)

    def test_call_identity(self):
        for key in self.call:
            with self.subTest(key=key), self.assertRaises(ValueError):
                changed = dict(self.call, **{key: self.call[key] + 1})
                batch.check_source([self.method], {'4': [changed]}, self.selected, self.handlers)

    def test_missing_call(self):
        with self.assertRaises(ValueError):
            batch.check_source([self.method], {'4': []}, self.selected, self.handlers)

    def test_duplicate_method(self):
        with self.assertRaises(ValueError):
            batch.check_source([self.method] * 2, {'4': [self.call]}, self.selected, self.handlers)

    def test_missing_table(self):
        self.handlers.clear()
        with self.assertRaises(ValueError):
            self.check()

    def test_duplicate_table(self):
        self.handlers *= 2
        with self.assertRaises(ValueError):
            self.check()

    def test_handler_order(self):
        self.handlers[0]['handlers'].reverse()
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_handler(self):
        self.handlers[0]['handlers'][1]['catch_type'] = None
        with self.assertRaises(ValueError):
            self.check()


class LinkedPaths(unittest.TestCase):
    def setUp(self):
        self.table = dict(id=8, rows=[dict(receiver=3, target=4, error=0)])
        prior = dict(caller=1, PC=3, end_PC=8, label='lookup', call_RVA=20, adapter_RVA=40)
        self.binding = dict(verified=True, linked_invoke=prior, runtime_table=deepcopy(self.table))
        self.enter = dict(prior, call_RVA=30, adapter_RVA=50, table=8, incoming=True, outgoing=False)
        self.call = dict(caller=4, PC=1, end_PC=4, call_RVA=100, adapter_RVA=110, label='insert')
        self.calls = [dict(self.call, kind='virtual-dispatch'),
                      dict(self.call, PC=4, end_PC=7, call_RVA=120, kind='selected')]
        self.paths = [self.enter, dict(self.call, incoming=True, outgoing=True, table=2)]

    def join(self):
        return batch.join(self.calls, self.paths, [4], self.binding, {'8': self.table}, 4)

    def test_relinked_caller_and_internal_dispatch(self):
        self.assertEqual(self.join(), self.enter)

    def test_changed_receiver_table(self):
        self.table['rows'][0]['receiver'] = 9
        with self.assertRaises(ValueError):
            self.join()

    def test_missing_target(self):
        self.table['rows'][0]['target'] = 5
        self.binding['runtime_table'] = self.table
        with self.assertRaises(ValueError):
            self.join()

    def test_failed_receiver(self):
        self.table['rows'][0]['error'] = 1
        self.binding['runtime_table'] = self.table
        with self.assertRaises(ValueError):
            self.join()

    def test_missing_entry(self):
        self.paths.pop(0)
        with self.assertRaises(ValueError):
            self.join()

    def test_missing_emitted_call(self):
        self.paths.pop()
        with self.assertRaises(ValueError):
            self.join()

    def test_entry_identity(self):
        for key in ('label', 'end_PC', 'table', 'incoming'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                batch.join(self.calls, [dict(self.enter, **{key: 0}), self.paths[1]], [4],
                           self.binding, {'8': self.table}, 4)

    def test_relocated_outgoing_address(self):
        self.paths[1]['call_RVA'] += 1
        with self.assertRaises(ValueError):
            self.join()

    def test_substituted_bridge(self):
        self.paths[1]['adapter_RVA'] += 1
        with self.assertRaises(ValueError):
            self.join()

    def test_duplicate_pc(self):
        self.paths.append(self.paths[1])
        with self.assertRaises(ValueError):
            self.join()

    def test_duplicate_machine_call(self):
        self.calls[1]['call_RVA'] = self.calls[0]['call_RVA']
        with self.assertRaises(ValueError):
            self.join()

    def test_incorrect_direction(self):
        self.paths[1]['outgoing'] = False
        with self.assertRaises(ValueError):
            self.join()
