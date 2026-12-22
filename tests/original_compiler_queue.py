"""Original selector, constructor, callback and complete receiver queue tests."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'compiler_queue', Path(__file__).resolve().parents[1] / 'scripts/original-compiler-queue.py')
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)


class CompilerQueue(unittest.TestCase):
    def setUp(self):
        raw = SimpleNamespace(name='example/Owner', methods=[], code=lambda m: m['code'])
        cls = dict(id=0, name=raw.name, origin=dict(sha256='a' * 64), method_ids=[])
        self.sources = SimpleNamespace(classes=[cls], raw=lambda c: raw)
        self.methods = raw.methods
        self.jobs = {}
        for uid in range(1, 8):
            name = '<init>' if uid == 2 else 'f' + str(uid)
            method = dict(name=name, descriptor='()V', access=1, code=dict(bytes=b'\xb1'))
            raw.methods.append(method)
            cls['method_ids'].append(uid)
            self.jobs[uid] = dict(class_id=0, method_id=uid, name=name, descriptor='()V',
                                  class_sha256='a' * 64, code_sha256=sha256(b'\xb1').hexdigest())
        self.selected = {'1': {}}
        self.cohort = dict(requests=[self.jobs[3]], requires_replay=[self.jobs[2]], deferred={})
        self.callbacks = dict(requests=[self.jobs[4], self.jobs[3]])
        self.dispatch = dict(
            linked=False, executed=False, receiver_pruning=False, actual_graph_installed=False,
            tables={}, records={}, ready=[], retained=[2], missing={}, requests=[self.jobs[5]], native={})
        for i, targets in [(1, [1, 5, 5]), (2, [3, 5, 6, 7])]:
            rows = [dict(receiver=j, target=uid, error=0) for j, uid in enumerate(targets)]
            self.dispatch['tables'][str(i)] = dict(id=i, diagnostic=None, array_target=None, array_error=13,
                                                   interface=True, resolved_method=1, rows=rows)
            self.dispatch['missing'][str(i)] = sorted(set(targets) - {1})
            self.dispatch['records'][str(i)] = dict(table=i)

    def prepare(self):
        return Q.prepare(self.sources, self.selected, self.cohort, self.callbacks, self.dispatch)

    def test_existing_tables_do_not_hide_targets_or_repeat_shared_implementations(self):
        before = deepcopy((self.selected, self.cohort, self.callbacks, self.dispatch))
        result = self.prepare()
        self.assertEqual([[r['method_id'] for r in part] for part in result['batches']], [[2, 3, 4, 5], [6, 7]])
        self.assertEqual(result['origins'][3], ['method', 'callback', 'virtual'])
        self.assertEqual(result['retained_only'], [6, 7])
        self.assertEqual(before, (self.selected, self.cohort, self.callbacks, self.dispatch))
        self.assertFalse(result['selection_complete'] or result['linked'] or result['executed'])

    def test_replay_only_constructor_is_compiled_once_even_when_also_requested_by_a_site(self):
        self.cohort['requests'].append(self.jobs[2])
        plan = self.prepare()
        self.assertEqual(plan['origins'][2], ['method', 'constructor'])
        self.assertEqual(sum(r['method_id'] == 2 for g in plan['batches'] for r in g), 1)
        self.cohort['requires_replay'] = [self.jobs[4]]
        self.assertRaisesRegex(ValueError, 'original constructor', self.prepare)

    def test_native_target_of_retained_table_never_enters_bytecode_queue(self):
        self.methods[-1].update(access=0x101, code=None)
        plan = self.prepare()
        self.assertEqual(plan['retained_only'], [6])
        self.assertNotIn(7, plan['origins'])
        self.assertEqual(plan['native'][7], dict(class_id=0, name='f7', descriptor='()V'))

    def test_duplicate_code_conflicts_and_unavailable_declarations_are_rejected(self):
        for bad in (dict(self.jobs[3], code_sha256='b' * 64), self.jobs[4], self.jobs[1],
                    dict(self.jobs[4], method_id=30)):
            self.callbacks['requests'] = [self.jobs[4], bad]
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.prepare()

    def test_unknown_or_changed_code_cannot_be_requested(self):
        self.methods[3]['code'] = dict(bytes=b'\x00\xb1')
        self.assertRaisesRegex(ValueError, 'Class or Code', self.prepare)
        self.methods[3].update(access=0x401, code=None)
        self.assertRaisesRegex(ValueError, 'Java implementation', self.prepare)

    def test_reject_lost_tables_changed_targets_and_premature_ready_sites(self):
        for key, value in [('records', {}), ('requests', []), ('ready', ['1']), ('receiver_pruning', True),
                           ('retained', [2, 2]), ('missing', {'1': [5], '2': [3, 5]})]:
            original = self.dispatch[key]
            self.dispatch[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.prepare()
            self.dispatch[key] = original
        self.dispatch['tables']['2']['rows'].reverse()
        self.assertRaisesRegex(ValueError, 'reordered receiver', self.prepare)

    def test_partitioning_respects_count_and_encoded_size(self):
        with patch.object(Q.REPLAY, 'MAX_REQUESTS', 2):
            self.assertEqual([len(part) for part in self.prepare()['batches']], [2, 2, 2])
        budget = max(len(Q.REPLAY._encoded([r])) for r in self.jobs.values())
        with patch.object(Q.REPLAY, 'MAX_REQUEST_BYTES', budget):
            self.assertEqual([len(part) for part in self.prepare()['batches']], [1] * 6)
