"""Ordinary Code readiness never follows from metadata or symbol names alone."""
import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('readiness_under_test',
    ROOT / 'scripts/original-method-readiness-source.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class OwnerSelection(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(method_id=7, class_id=3, class_sha256='a' * 64),
                     dict(method_id=8, class_id=1, class_sha256='b' * 64),
                     dict(method_id=9, class_id=3, class_sha256='a' * 64)]
        self.known = dict(class_id=1, source_sha256='b' * 64)

    def test_owners_are_unique_sorted_and_exclude_existing_states(self):
        self.assertEqual(R.required_classes(self.rows, []), [1, 3])
        self.assertEqual(R.required_classes(self.rows, [self.known]), [3])
        self.assertEqual(R.required_classes(self.rows, [self.known, dict(class_id=3, source_sha256='a' * 64)]), [])

    def test_class_identity_conflict(self):
        self.assertRaises(ValueError, R.required_classes, self.rows, [dict(self.known, source_sha256='c' * 64)])
        self.rows[2]['class_sha256'] = 'c' * 64
        self.assertRaises(ValueError, R.required_classes, self.rows, [])

    def test_duplicate_or_invalid_owner_request(self):
        self.assertRaises(ValueError, R.required_classes, self.rows, [self.known, self.known])
        self.assertRaises(ValueError, R.required_classes, self.rows * 2, [])
        for key, value in [('method_id', False), ('class_id', -1), ('class_sha256', 'abcd')]:
            self.assertRaises(ValueError, R.required_classes, [dict(self.rows[0], **{key: value})], [])


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.model = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1,
            pool_bytes=128, row_bytes=32, source_epoch=19, namespace_token=29,
            original_method_capacity=40, original_Class_count=4,
            rows=[[7, 1, 1, 2, None, 'boom_m7'], [17, 2, 20, 0, None, None],
                  [23, 3, 1, 1, 'boom_m23', None]],
            row_counts=dict(ready=1, pending=1, gap=1))
        self.original = dict(UID=17, Class=2, access=20, name='getContents',
            descriptor='()[[Ljava/lang/Object;', Class_SHA256='a' * 64, Code_SHA256='b' * 64)
        self.functions = {name: name + ' PROC\n ret\n' + name + ' ENDP\n'
                          for name in ('boom_m17', 'boom_m17_body')}
        self.selection = dict(selected_methods={'17': dict(class_id=2, name='getContents',
            descriptor='()[[Ljava/lang/Object;', source_sha256='a' * 64, code_sha256='b' * 64)},
            selected_classes=[dict(class_id=2)],
            selected_function_sha256={name: R.sha(body) for name, body in self.functions.items()})
        self.before = '; Retained complete imports and original owner.\n' + R.M.render(self.model)[0]

    def project(self, **changes):
        args = dict(previous=self.before, model=self.model, selection=self.selection,
                    originals=[self.original], procedures=self.functions)
        args.update(changes)
        return R.project(**args)

    def test_promotes_gap_and_restores_every_original_byte(self):
        snapshot = copy.deepcopy((self.model, self.selection, self.original, self.functions))
        text, model, proof = self.project()
        self.assertEqual(model['rows'][1], [17, 2, 20, 1, 'boom_m17', None])
        self.assertEqual(model['rows'][::2], self.model['rows'][::2])
        self.assertEqual(model['row_counts'], dict(ready=2, pending=1, gap=0))
        self.assertTrue(text.startswith('EXTERN boom_m17:PROC\n' + self.before.split('.const\n')[0]))
        self.assertEqual(R.restore(text, model, proof), self.before)
        self.assertEqual((self.model, self.selection, self.original, self.functions), snapshot)
        self.assertFalse(proof['actual_graph_installed'])

    def test_pending_entry_does_not_add_duplicate_import(self):
        self.model['rows'][1][3:] = [2, None, 'boom_m17']
        self.model['row_counts'] = R.counts(self.model['rows'])
        self.before = R.M.render(self.model)[0]
        text, model, proof = self.project()
        self.assertEqual(proof['added_imports'], '')
        self.assertEqual(model['row_counts'], dict(ready=2, pending=1, gap=0))
        self.assertEqual(R.restore(text, model, proof), self.before)

    def test_real_backend_frame_header(self):
        self.functions['boom_m17_body'] = ('boom_m17_body PROC FRAME\n'
            ' sub rsp,40\n .allocstack 40\n .endprolog\n add rsp,40\n ret\nboom_m17_body ENDP\n')
        self.selection['selected_function_sha256']['boom_m17_body'] = R.sha(self.functions['boom_m17_body'])
        text, model, proof = self.project()
        self.assertEqual(R.restore(text, model, proof), self.before)

    def test_batch_preserves_uid_order_without_growing_namespace(self):
        original = dict(self.original, UID=7, Class=1, access=1, name='other', descriptor='()V')
        self.selection['selected_classes'].append(dict(class_id=1))
        self.selection['selected_methods']['7'] = dict(class_id=1, name='other',
            descriptor='()V', source_sha256='a' * 64, code_sha256='b' * 64)
        for name in ('boom_m7', 'boom_m7_body'):
            self.functions[name] = name + ' PROC\n ret\n' + name + ' ENDP\n'
            self.selection['selected_function_sha256'][name] = R.sha(self.functions[name])
        text, model, proof = self.project(originals=[self.original, original])
        self.assertEqual([row['UID'] for row in proof['promoted']], [7, 17])
        self.assertEqual(model['row_counts'], dict(ready=3, pending=0, gap=0))
        self.assertEqual(model['original_method_capacity'], 40)
        self.assertEqual(R.restore(text, model, proof), self.before)

    def test_metadata_and_selected_name_are_not_executable_evidence(self):
        for key in ('class_id', 'name', 'descriptor', 'source_sha256', 'code_sha256'):
            selection = copy.deepcopy(self.selection)
            selection['selected_methods']['17'][key] = 'different'
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.project(selection=selection)
        for selection in (dict(self.selection, selected_classes=[]),
                          dict(self.selection, selected_methods={}),
                          dict(self.selection, selected_function_sha256={})):
            with self.subTest(selection=selection), self.assertRaises(ValueError):
                self.project(selection=selection)

    def test_rejects_missing_foreign_or_modified_procedures(self):
        bad = [dict(self.functions, boom_m17='boom_m17 PROC\n int 3\nboom_m17 ENDP\n'),
               {'boom_m17': self.functions['boom_m17']}, {},
               dict(self.functions, boom_m18='boom_m18 PROC\n ret\nboom_m18 ENDP\n')]
        for functions in bad:
            with self.subTest(functions=functions), self.assertRaises(ValueError):
                self.project(procedures=functions)
        selection = copy.deepcopy(self.selection)
        functions = dict(self.functions, boom_m17='boom_m17 PROC\nboom_m18 PROC\n ret\nboom_m18 ENDP\nboom_m17 ENDP\n')
        selection['selected_function_sha256']['boom_m17'] = R.sha(functions['boom_m17'])
        with self.assertRaises(ValueError):
            self.project(selection=selection, procedures=functions)

    def test_rejects_nonordinary_or_unbounded_cohorts(self):
        changes = [('name', '<init>'), ('name', '<clinit>'), ('access', 0x100),
                   ('access', 0x400), ('access', True), ('UID', -1), ('UID', True),
                   ('UID', 40), ('Class', 4), ('Class_SHA256', 'z' * 64),
                   ('Code_SHA256', ''), ('generated', True), ('transformed', True)]
        for key, value in changes:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                self.project(originals=[dict(self.original, **{key: value})])
        for originals in ([], [self.original, self.original]):
            with self.assertRaises(ValueError):
                self.project(originals=originals)

    def test_rejects_mismatched_or_already_ready_row(self):
        for field, value in ((0, 18), (1, 1), (2, 1)):
            model = copy.deepcopy(self.model)
            model['rows'][1][field] = value
            before = R.M.render(model)[0]
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.project(previous=before, model=model)
        model = copy.deepcopy(self.model)
        model['rows'][1][3:] = [1, 'boom_m17', None]
        model['row_counts'] = R.counts(model['rows'])
        with self.assertRaises(ValueError):
            self.project(previous=R.M.render(model)[0], model=model)

    def test_rejects_changed_current_owner_or_missing_import(self):
        for before in (self.before.replace(' DWORD 17,2,20,0', ' DWORD 17,1,20,0'),
                       self.before.replace('EXTERN boom_m7:PROC\n', ''),
                       self.before.replace('\n', '\r\n'), self.before + '.const\n'):
            with self.subTest(before=before), self.assertRaises(ValueError):
                self.project(previous=before)

    def test_inverse_rejects_changed_result_model_or_proof(self):
        text, model, proof = self.project()
        with self.assertRaises(ValueError):
            R.restore(text + '; changed\n', model, proof)
        for key in ('prefix', 'previous_SHA256'):
            changed = copy.deepcopy(proof)
            changed[key] += 'x'
            with self.subTest(key=key), self.assertRaises(ValueError):
                R.restore(text, model, changed)
        changed = copy.deepcopy(model)
        changed['rows'][0][1] = 0
        with self.assertRaises(ValueError):
            R.restore(text, changed, proof)


if __name__ == '__main__':
    unittest.main()
