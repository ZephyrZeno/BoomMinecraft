"""Method-only requests keep missing Class state visible across dependency resolution."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-method-batch-readiness.py'
spec = importlib.util.spec_from_file_location('method_batch_readiness', path)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def original(uid, owner):
    return dict(UID=uid, Class=owner, name='convert', descriptor='()I', access=1,
                Class_SHA256=str(owner) * 64, Code_SHA256=str(uid) * 64)


def selected(row):
    return dict(class_id=row['Class'], name=row['name'], descriptor=row['descriptor'],
                source_sha256=row['Class_SHA256'], code_sha256=row['Code_SHA256'])


class MethodBatchTests(unittest.TestCase):
    def setUp(self):
        self.methods = [original(1, 2), original(2, 3), original(3, 3), original(4, 4)]
        self.roots = [dict(UID=r['UID'], ClassID=r['Class'], name=r['name'], descriptor=r['descriptor'],
                           origin=dict(sha256=r['Class_SHA256']), Code_SHA256=r['Code_SHA256'])
                      for r in self.methods[:2]]
        self.old = dict(selected_classes=[dict(class_id=i, source_sha256=str(i) * 64) for i in (2, 4)],
                        selected_methods={'0': selected(original(0, 2))})
        self.new = deepcopy(self.old)
        for i in (0, 3):
            row = self.methods[i]
            self.new['selected_methods'][str(row['UID'])] = selected(row)

    def plan(self):
        return gate.partition(self.old, self.roots, self.methods, [1])

    def test_group_requests_and_dependencies(self):
        before = deepcopy((self.old, self.methods, self.roots))
        plan = self.plan()
        self.assertEqual(plan, dict(requests=[1], available=[1, 4], deferred_requests=[2],
                                    missing_classes=[dict(class_id=3, methods=[2, 3])]))
        self.assertEqual(gate.verify_selection(self.old, self.new, plan, self.methods), [1, 4])
        self.assertEqual(before, (self.old, self.methods, self.roots))

    def test_observed_method_cannot_be_dropped(self):
        for required in ([], [2], [3], [5]):
            with self.assertRaises(ValueError):
                gate.partition(self.old, self.roots, self.methods, required)

    def test_reject_wrong_class_or_method_replay(self):
        for edit in [dict(Class=4), dict(Class_SHA256='0' * 64), dict(Code_SHA256='0' * 64),
                     dict(name='other'), dict(descriptor='()J')]:
            with patch.dict(self.methods[0], edit), self.assertRaises(ValueError):
                self.plan()
        with patch.dict(self.old['selected_classes'][0], source_sha256='1' * 64), self.assertRaises(ValueError):
            self.plan()

    def test_no_ambiguous_identities(self):
        for items in (self.roots, self.methods, self.old['selected_classes']):
            items.append(deepcopy(items[0]))
            with self.assertRaises(ValueError):
                self.plan()
            items.pop()

    def test_missing_class_may_become_available(self):
        self.old['selected_classes'].append(dict(class_id=3, source_sha256='3' * 64))
        self.assertEqual(self.plan()['requests'], [1, 2])
        self.assertEqual(self.plan()['missing_classes'], [])

    def test_nonordinary_code_cannot_enter(self):
        for edit in [dict(name='<init>'), dict(name='<clinit>'), dict(access=256), dict(access=1024)]:
            with patch.dict(self.methods[3], edit), self.assertRaises(ValueError):
                self.plan()

    def test_newly_pulled_unready_or_unverified_dependency(self):
        plan = self.plan()
        for row in [self.methods[1], self.methods[2], original(7, 4)]:
            with patch.dict(self.new['selected_methods'], {str(row['UID']): selected(row)}), self.assertRaises(ValueError):
                gate.verify_selection(self.old, self.new, plan, self.methods)

    def test_dependency_code_and_existing_rows_are_immutable(self):
        plan = self.plan()
        for uid in ('0', '4'):
            with patch.dict(self.new['selected_methods'][uid], code_sha256='e' * 64), self.assertRaises(ValueError):
                gate.verify_selection(self.old, self.new, plan, self.methods)
        del self.new['selected_methods']['1']
        with self.assertRaises(ValueError):
            gate.verify_selection(self.old, self.new, plan, self.methods)

    def test_reject_added_class_storage(self):
        self.new['selected_classes'].append(dict(class_id=3, source_sha256='3' * 64))
        with self.assertRaises(ValueError):
            gate.verify_selection(self.old, self.new, self.plan(), self.methods)


if __name__ == '__main__':
    unittest.main()
