"""Check complete pending receiver batches and changes to an existing diagnostic table."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-dispatch-target-batch.py'
spec = importlib.util.spec_from_file_location('dispatch_target_batch', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def target(uid):
    return dict(kind='unselected_method', symbol=f'boom_m{uid}', class_id=8, binding=None,
                source_sha256='b' * 64, method=dict(id=uid, code_sha256='a' * 64,
                name=f'm{uid}', descriptor='()I', assembly_emitted=True, stage='assembly_emitted_unlinked'))


def procedures(text):
    return {name: text[a:b] for name, (a, b) in M.REUSE.B.procedure_spans(text).items()}


class TargetBatch(unittest.TestCase):
    def setUp(self):
        self.rows = M.REUSE.D.rows([target(9), target(13), target(14)])
        self.dispatch = dict(verified=True, complete_cached_data_replay=True, receiver_pruning=False,
                             unselected_target_UIDs=[9, 13, 14],
                             target_Code_selection=[dict(UID=i, original_Code_selected=i == 12)
                                                    for i in (9, 12, 13, 14)])
        self.pending = dict(rows=self.rows, diagnostic_only=True, dispatch_rows_pruned=False,
                            provided_methods_added=0)
        self.selection = dict(selected_methods={'12': {}}, selected_function_sha256={'boom_m12': 'c' * 64})
        old = M.REUSE.D.rows([target(12), target(13), target(42)])
        self.before = M.REUSE.D.body(old, context_rows=True)
        self.exports = ['boom_m12', 'boom_m12_body']
        self.retired, self.proof = M.RETIRE.ORDINARY.retire(
            self.before, self.exports[:1], factories=set(), allowed_missing=set())

    def project(self):
        return M.project(self.before, self.retired, self.proof, self.exports, self.selection,
                         self.dispatch, self.pending)

    def test_full_transition_and_requests(self):
        text, check = self.project()
        self.assertEqual(check['added'], ['boom_m14', 'boom_m9'])
        self.assertEqual(check['removed'], ['boom_m12'])
        self.assertEqual([(r['symbol'], r['row']) for r in check['retained']], [('boom_m13', 2)])
        self.assertEqual([r['id'] for r in check['rows']], [4, 5])
        self.assertEqual([r['method_id'] for r in check['requests']], [9, 13, 14])
        self.assertEqual(check['requests'][0], dict(class_id=8, method_id=9, name='m9', descriptor='()I',
                                                   class_sha256='b' * 64, code_sha256='a' * 64))
        self.assertFalse(check['full_game_ready'])
        self.assertEqual(check['provided_methods_added'], 0)
        changed = M.verify_procedures(check, check['role'], self.before, text,
                                      procedures(self.before), procedures(text))
        self.assertEqual(changed, {'boom_m9', 'boom_m12', 'boom_m14'})

    def test_missing_or_extra_target(self):
        for targets in ([9, 13], [9, 13, 14, 15], [9, 14, 14], [9, 13, 17]):
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                M.requests(self.rows, targets, {}, set())

    def test_duplicate_method(self):
        self.rows[1] = deepcopy(self.rows[0])
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_invalid_origin(self):
        for key, value in (('name', '<init>'), ('name', '<clinit>'), ('code_sha256', 'z' * 64),
                           ('assembly_emitted', False), ('stage', 'unverified'), ('id', True)):
            rows = deepcopy(self.rows)
            rows[0]['method'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.requests(rows, [9, 13, 14], {}, set())

    def test_orphan_body(self):
        self.selection['selected_function_sha256']['boom_m9_body'] = 'd' * 64
        with self.assertRaises(ValueError):
            self.project()

    def test_already_selected(self):
        self.selection['selected_methods']['9'] = {}
        with self.assertRaises(ValueError):
            self.project()

    def test_cannot_retire_and_append_same_target(self):
        self.exports.append('boom_m14')
        with self.assertRaises(ValueError):
            self.project()

    def test_retained_origin_changed(self):
        next(r for r in self.rows if r['symbol'] == 'boom_m13')['source_sha256'] = 'a' * 64
        with self.assertRaises(ValueError):
            self.project()

    def test_pruning_rejected(self):
        self.dispatch['receiver_pruning'] = True
        with self.assertRaises(ValueError):
            self.project()

    def test_missing_receiver_row(self):
        self.dispatch['target_Code_selection'].pop()
        with self.assertRaises(ValueError):
            self.project()

    def test_wrong_retirement(self):
        self.retired += '\n'
        with self.assertRaises(ValueError):
            self.project()

    def test_assembler_input_and_unchanged_procedures(self):
        text, check = self.project()
        prior, current = procedures(self.before), procedures(text)
        for role, body, actual in (
                (M.RETIRE.CTOR_BANK, text, current), (check['role'], text + '\n', current),
                (check['role'], text, dict(current, boom_m42='different')),
                (check['role'], text, dict(current, boom_m55='extra'))):
            with self.assertRaises(ValueError):
                M.verify_procedures(check, role, self.before, body, prior, actual)


if __name__ == '__main__':
    unittest.main()
