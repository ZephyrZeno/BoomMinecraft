"""Rebuild earlier MethodHandle batches while preserving order, hashes and source ownership."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-method-readiness-chain.py'
spec = spec_from_file_location('readiness_chain', path)
C = module_from_spec(spec)
spec.loader.exec_module(C)
R = C.R


class History(unittest.TestCase):
    def setUp(self):
        self.base = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
                         row_bytes=32, source_epoch=10, namespace_token=11, original_method_capacity=40,
                         original_Class_count=4, rows=[[4, 1, 1, 0, None, None], [7, 2, 1, 2, None, 'boom_m7'],
                                                       [9, 3, 1, 0, None, None], [11, 2, 1, 1, 'boom_m11', None]],
                         row_counts=dict(ready=1, pending=1, gap=2))
        self.source = '; preserved prefix\n' + R.M.render(self.base)[0]
        self.selection = dict(selected_classes=[dict(class_id=i) for i in (1, 2, 3)],
                              selected_methods={}, selected_function_sha256={})
        self.history, self.methods, self.procedures = [], [], {}
        text, model = self.source, self.base
        for ids in ((4, 7), (9,)):
            methods, code = [], {}
            for uid in ids:
                cid = {4: 1, 7: 2, 9: 3}[uid]
                meta = dict(class_id=cid, name='get', descriptor='()I',
                            source_sha256='a' * 64, code_sha256='b' * 64)
                self.selection['selected_methods'][str(uid)] = meta
                methods.append(dict(UID=uid, Class=cid, access=1, name='get', descriptor='()I',
                                    Class_SHA256=meta['source_sha256'], Code_SHA256=meta['code_sha256']))
                for name in (f'boom_m{uid}', f'boom_m{uid}_body'):
                    code[name] = name + ' PROC\n ret\n' + name + ' ENDP\n'
                    self.selection['selected_function_sha256'][name] = R.sha(code[name])
            text, model, proof = R.project(text, model, self.selection, methods, code)
            self.history.append(dict(verified=True, inverse=proof,
                                     unit=dict(complete_COFF_equal=True, projected_sha256=R.sha(text))))
            self.methods.extend(methods)
            self.procedures.update(code)
        self.expected = text, model
        self.digest = R.sha(text)

    def rebuild(self):
        return C.rebuild(self.source, self.base, self.selection, self.methods, self.procedures,
                         self.history, installed_sha256=self.digest)

    def test_exact_source_and_import_order(self):
        initial = deepcopy((self.history, self.base))
        self.assertEqual(self.rebuild(), self.expected)
        self.assertEqual(initial, (self.history, self.base))
        self.assertTrue(self.expected[0].startswith('EXTERN boom_m9:PROC\nEXTERN boom_m4:PROC\n'))

    def test_missing_last_batch(self):
        self.history.pop()
        self.digest = self.history[0]['unit']['projected_sha256']
        self.assertRaises(ValueError, self.rebuild)

    def test_reordered_promotions(self):
        self.history[0]['inverse']['promoted'].reverse()
        self.assertRaises(ValueError, self.rebuild)

    def test_reordered_batches(self):
        self.history.reverse()
        self.assertRaises(ValueError, self.rebuild)

    def test_changed_intermediate_source(self):
        self.history[0]['unit']['projected_sha256'] = 'a' * 64
        self.assertRaises(ValueError, self.rebuild)

    def test_incorrect_old_row(self):
        self.history[0]['inverse']['promoted'][0]['old_row'][1] += 1
        self.assertRaises(ValueError, self.rebuild)

    def test_missing_new_import(self):
        self.history[0]['inverse']['added_imports'] = ''
        self.assertRaises(ValueError, self.rebuild)

    def test_wrong_counts(self):
        self.history[0]['inverse']['row_counts']['ready'] += 1
        self.assertRaises(ValueError, self.rebuild)

    def test_unpaired_object(self):
        self.history[1]['unit']['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.rebuild)

    def test_body_changed_after_prior_selection(self):
        self.procedures['boom_m4_body'] = self.procedures['boom_m4_body'].replace('ret', 'nop')
        self.assertRaises(ValueError, self.rebuild)

    def test_wrong_installed_assembly(self):
        self.digest = 'f' * 64
        self.assertRaises(ValueError, self.rebuild)


if __name__ == '__main__':
    unittest.main()
