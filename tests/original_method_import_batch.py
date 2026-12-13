"""Tests for selecting complete original method groups against one parent."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-method-import-batch.py'
spec = importlib.util.spec_from_file_location('method_import_batch', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def request(uid, cid=20):
    return dict(UID=uid, ClassID=cid, name='call', Code_length=7, Code_SHA256=str(uid),
                origin=dict(sha256=str(cid)), already_selected_Code=False)


def obj(uid, *imports):
    return dict(UID=uid, exports=[f'boom_m{uid}', f'boom_m{uid}_body'], imports=list(imports),
                assembly=dict(digest=str(uid)), canonical_assembly=dict(digest=str(uid)),
                complete_COFF_equal=True)


def report(*units, known=(), diagnostics=(), missing=(), replace=()):
    return dict(actual_build='image', actual_PE='linked', verified=True, complete_COFF_equal=True,
                linked=False, executed=False, actual_graph_installed=False, units=list(units),
                available_imports=list(known), diagnostic_imports=list(diagnostics),
                absent_imports=list(missing), diagnostic_replacements_required=list(replace))


class OriginalMethodImports(unittest.TestCase):
    def setUp(self):
        self.roots = [2, 1, 4]
        self.items = [request(i) for i in range(1, 6)]
        self.reports = [
            report(obj(1, 'boom_m3'), obj(2, 'boom_m3'), obj(4, 'boom_m5'),
                   diagnostics=['boom_m3', 'boom_m5'], replace=['boom_m1', 'boom_m2', 'boom_m4']),
            report(obj(3, 'boom_m1', 'heap'), obj(5, 'boom_m6', 'boom_batch_call_7_2_185'),
                   known=['heap'], diagnostics=['boom_m1'], missing=['boom_m6', 'boom_batch_call_7_2_185'],
                   replace=['boom_m3', 'boom_m5'])]

    def scan(self):
        return M.plan(self.reports, self.items, self.roots, {20})

    def test_shared_and_recursive_calls_stay_together(self):
        before = deepcopy(self.reports)
        result = self.scan()
        self.assertEqual(result['eligible_roots'], [2, 1])
        self.assertEqual([u['UID'] for u in result['units']], [2, 1, 3])
        self.assertEqual(result['diagnostic_replacements_required'], ['boom_m1', 'boom_m2', 'boom_m3'])
        self.assertEqual(result['available_imports'], ['heap'])
        self.assertEqual(result['dependency_UIDs'], [6])
        self.assertFalse(result['actual_graph_installed'] or result['executed'])
        self.assertEqual(self.reports, before)

    def test_propagates_blockers_without_installing_partial_methods(self):
        result = self.scan()
        failure, = result['deferred_roots']
        self.assertEqual(failure['UID'], 4)
        self.assertEqual(failure['blockers'][0]['UID'], 5)
        self.assertEqual({q['symbol'] for q in failure['blockers'][0]['reasons']},
                         {'boom_m6', 'boom_batch_call_7_2_185'})

    def test_diagnostic_without_code_is_never_available(self):
        self.reports.pop()
        self.items = [row for row in self.items if row['UID'] in self.roots]
        result = self.scan()
        self.assertEqual(result['eligible_roots'], [])
        self.assertEqual(result['dependency_UIDs'], [3, 5])
        self.assertEqual(result['diagnostic_replacements_required'], [])

    def test_class_state_blocks_every_dependent_root(self):
        self.items[2]['ClassID'] = 30
        self.assertEqual(self.scan()['eligible_roots'], [])
        self.items[2].update(ClassID=20, name='<clinit>')
        self.assertEqual(self.scan()['eligible_roots'], [])

    def test_unreachable_helpers_are_excluded(self):
        self.roots = [1]
        self.assertEqual([u['UID'] for u in self.scan()['units']], [1, 3])

    def test_matching_duplicate_and_changed_duplicate(self):
        self.reports.append(deepcopy(self.reports[0]))
        self.assertEqual(len(self.scan()['units']), 3)
        self.reports[-1]['units'][0].update(assembly=dict(digest='other'),
                                            canonical_assembly=dict(digest='other'))
        with self.assertRaisesRegex(ValueError, 'Conflicting duplicate'):
            self.scan()

    def test_incomplete_import_inventory(self):
        self.reports[1]['available_imports'].clear()
        with self.assertRaisesRegex(ValueError, 'Incomplete external'):
            self.scan()

    def test_foreign_image_or_unqualified_pair(self):
        for change in (dict(actual_build='other'), dict(actual_PE='other'), dict(linked=True),
                       dict(complete_COFF_equal=False), dict(verified=False)):
            old = deepcopy(self.reports)
            self.reports[0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.scan()
            self.reports = old

    def test_conflict_with_existing_method(self):
        self.reports[0]['diagnostic_imports'].remove('boom_m3')
        self.reports[0]['available_imports'].append('boom_m3')
        with self.assertRaisesRegex(ValueError, 'collides'):
            self.scan()

    def test_missing_retirement_authority(self):
        self.reports[1]['diagnostic_replacements_required'].remove('boom_m3')
        with self.assertRaisesRegex(ValueError, 'unverified diagnostic'):
            self.scan()

    def test_extra_export_and_changed_canonical_source(self):
        self.reports[0]['units'][0]['exports'].append('boom_m6')
        with self.assertRaises(ValueError):
            self.scan()
        self.reports[0]['units'][0]['exports'].pop()
        self.reports[0]['units'][0]['canonical_assembly']['digest'] = 'changed'
        with self.assertRaises(ValueError):
            self.scan()

    def test_missing_request_or_duplicate_root(self):
        self.items.pop()
        with self.assertRaises(ValueError):
            self.scan()
        self.items.append(request(5))
        self.roots.append(2)
        with self.assertRaises(ValueError):
            self.scan()
