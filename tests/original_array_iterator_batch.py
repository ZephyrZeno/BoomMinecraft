"""Check source-based batching of an iterator predicate and a bounded array write."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'array_iterator_plan', Path(__file__).resolve().parents[1] / 'scripts/original-array-iterator-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)

# Synthetic loop with local 3 counting elements, array in 1 and iterator in 2.
CODE = bytes.fromhex('1d 2b be a20021 2c b900030100 9a0009 2b 1d b80004 b0 '
                     '2b 1d 2c b900050100 53 840301 a7ffdf 2c b0')


class ArrayShape(unittest.TestCase):
    def setUp(self):
        self.ops = list(M.B.Q.B.IR.stream(CODE))
        self.members = {3: M.TEST.copy(), 4: M.COPY.copy(), 5: M.READ.copy()}

    def match(self):
        return M._loop(self.ops, self.ops[5], self.members.__getitem__)

    def test_counted_fill(self):
        load, read, bounds = self.match()
        self.assertEqual((load['pc'], read['pc']), (6, 24))
        self.assertEqual(bounds, dict(array=1, index=3, header_PC=0, store_PC=29, exit_PC=36))

    def test_consistent_locals(self):
        for pos in (0, 1, 4, 7, 8, 11, 12, 13):
            with self.subTest(pos=pos):
                self.setUp()
                self.ops[pos]['operand']['Local'] = 0
                self.assertIsNone(self.match())

    def test_aliasing(self):
        for pos in (4, 13):
            self.ops[pos]['operand']['Local'] = 1
        self.assertIsNone(self.match())

    def test_branch_targets(self):
        for pos in (3, 6, 17):
            with self.subTest(pos=pos):
                self.setUp()
                self.ops[pos]['operand']['Branch'] += 1
                self.assertIsNone(self.match())

    def test_wrong_store_or_bounds(self):
        for pos in (2, 3, 6, 10, 14, 15, 16, 17):
            with self.subTest(pos=pos):
                self.setUp()
                self.ops[pos]['opcode'] = 0
                self.assertIsNone(self.match())

    def test_non_unit_increment(self):
        self.ops[16]['operand']['Increment']['amount'] = 2
        self.assertIsNone(self.match())

    def test_wrong_member(self):
        for index in (3, 4, 5):
            with self.subTest(index=index):
                self.setUp()
                self.members[index]['owner'] = 'AnotherClass'
                self.assertIsNone(self.match())

    def test_call_arity(self):
        self.ops[14]['operand']['Interface']['count'] = 2
        self.assertIsNone(self.match())

    def test_missing_exit_or_discontinuous_code(self):
        self.assertIsNone(M._loop(self.ops[:18], self.ops[5], self.members.__getitem__))
        self.ops[9]['next'] += 1
        self.assertIsNone(self.match())

    def test_wrong_predicate_evidence(self):
        with self.assertRaises(ValueError):
            M._loop(self.ops, dict(self.ops[5], opcode=182), self.members.__getitem__)


class ArrayBatch(unittest.TestCase):
    def setUp(self):
        self.sources = SimpleNamespace(classes={5: dict(method_ids=[11, 12])})
        self.selection = dict(selected_methods={'10': {}}, unprovided_diagnostic_symbols=['boom_m12'])
        target = dict(UID=11, ClassID=5, access=1, name='hasNext', descriptor='()Z')
        read = dict(UID=12, ClassID=5, access=1, name='next', descriptor='()Ljava/lang/Object;')
        host = dict(UID=10, access=1, descriptor='()[Ljava/lang/Object;', already_selected_Code=True)
        self.loc = dict(operation=list(M.B.Q.B.IR.stream(CODE))[5], original=host, member=M.TEST)
        self.stop = dict(target=target, failures=[dict(depth=2, class_id=6, UID=10, PC=7)],
                         class_failure_locations={'6': self.loc}, actual_build='build',
                         actual_PE='executable', actual_observation='observed')
        self.seed = dict(original_method_roots=[target], compiler_requests=[11], calls=['predicate'],
                         deferred_UIDs=[], pending_interface_targets=[], dispatch_rows_pruned=False)
        self.plan = dict(self.seed, original_method_roots=[target, read], calls=['predicate', 'read'])
        self.test = dict(site_selected=True, table_selected=True, groups={11: [8, 9]}, PC=7, member=M.TEST)
        self.read = dict(self.test, groups={12: [8, 9, 13]}, PC=24, member=M.READ)
        self.body = dict(bytes=CODE, handlers=[])
        raw = SimpleNamespace(member={3: M.TEST, 4: M.COPY, 5: M.READ}.__getitem__)
        self.stub(M.B.Q.V.V, '_original', return_value=(None, None, raw, self.body))
        self.stub(M.B.Q.V.I, '_cache', return_value={})
        self.stub(M.B.Q.J, '_interface_site',
                  side_effect=lambda *args: {7: self.test, 24: self.read}[args[-1]['pc']])
        self.stub(M.B.Q.B, '_method', return_value=(read, raw, self.body))
        self.partition = self.stub(M.B, 'partition', return_value=self.plan)
        self.stub(M.D.REPLAY, 'requests',
                  side_effect=lambda stop, batch: [m['UID'] for m in batch['original_method_roots']])

    def stub(self, obj, name, **kwargs):
        p = patch.object(obj, name, **kwargs)
        self.addCleanup(p.stop)
        return p.start()

    def expand(self, limit=2):
        return M.expand(self.sources, self.selection, self.stop, self.seed, max_methods=limit)

    def test_prepare_preserves_seed_and_receiver_tables(self):
        self.stub(M.VIEWS, 'prepare', return_value=dict(kind='bytecode', stop=self.stop, request=self.seed))
        result = M.prepare(self.sources, self.selection, [], None, None, None, max_methods=2)
        self.assertIs(result['initial_request'], self.seed)
        self.assertEqual(result['expansion'], 'array-iterator')
        batch = result['request']
        self.assertEqual(batch['compiler_requests'], [11, 12])
        self.assertEqual(batch['entry'], 'observed')
        self.assertEqual(batch['loop_companion']['receivers'], [8, 9])
        self.assertFalse(batch['loop_companion']['execution_inferred'])
        self.assertEqual(batch['loop_companion']['dispatch']['groups'], {12: [8, 9, 13]})
        self.assertTrue(self.partition.call_args.kwargs['include_interfaces'])
        self.assertEqual(self.partition.call_args.kwargs['max_methods'], 2)

    def test_unrelated_result_passes_through(self):
        for item in (dict(kind='other'), dict(kind='bytecode', expansion='prior')):
            with patch.object(M.VIEWS, 'prepare', return_value=item):
                self.assertIs(M.prepare(None, None, [], None, None, None), item)

    def test_split_or_missing_receiver(self):
        for groups in ({12: [8], 15: [9]}, {12: [9]}, {12: [8, 9], 15: [8, 9]}):
            self.read['groups'] = groups
            self.assertIsNone(self.expand())
        self.partition.assert_not_called()

    def test_unselected_site_or_table(self):
        for site in (self.test, self.read):
            for field in ('site_selected', 'table_selected'):
                with patch.dict(site, {field: False}):
                    self.assertIsNone(self.expand())

    def test_multiple_deepest_frames(self):
        self.stop['failures'] *= 2
        self.assertIsNone(self.expand())

    def test_inconsistent_frame(self):
        self.stop['failures'][0]['PC'] += 1
        with self.assertRaises(ValueError):
            self.expand()

    def test_budget_and_pending_targets(self):
        self.assertIsNone(self.expand(1))
        self.seed['pending_interface_targets'] = [19]
        self.assertIsNone(self.expand())
        self.partition.assert_not_called()

    def test_handler_requires_separate_analysis(self):
        self.body['handlers'] = [{}]
        self.assertIsNone(self.expand())

    def test_incomplete_expansion_is_discarded(self):
        self.plan['deferred_UIDs'] = [19]
        self.assertIsNone(self.expand())
        self.assertNotIn('loop_companion', self.seed)

    def test_changed_seed_call(self):
        self.plan['calls'] = ['different']
        with self.assertRaises(ValueError):
            self.expand()

    def test_already_selected_reader(self):
        self.selection['selected_methods']['12'] = {}
        self.assertIsNone(self.expand())


if __name__ == '__main__':
    unittest.main()
