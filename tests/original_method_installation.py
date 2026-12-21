"""Check partitioning of original Code across ordinary and constructor entry directories."""
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-method-installation.py'
spec = importlib.util.spec_from_file_location('original_method_installation', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Installation(unittest.TestCase):
    def setUp(self):
        self.methods = [dict(UID=uid, Class=32, name=name, descriptor='()V', access=1,
                             Class_SHA256='a' * 64, Code_SHA256=str(uid) * 64)
                        for uid, name in ((4, '<init>'), (5, 'next'), (6, 'get'), (7, '<init>'))]
        self.exports = {f'boom_m{uid}{tail}' for uid in range(4, 8) for tail in ('', '_body')}
        self.exports.add('boom_batch_call_32_9_182')
        selected = {str(m['UID']): dict(class_id=m['Class'], name=m['name'], descriptor=m['descriptor'],
                                        source_sha256=m['Class_SHA256'], code_sha256=m['Code_SHA256'])
                    for m in self.methods}
        self.patch = dict(pending=[], retired=['boom_m5'],
                          additions=dict(selected_methods=selected,
                                         selected_function_sha256=dict.fromkeys(self.exports, 'a' * 64)))
        self.machine = dict(verified=True, all_imports_resolved=True, units=[dict(complete_COFF_equal=True)],
                            diagnostic_replacements_required=['boom_m4', 'boom_m5'],
                            original_replay=dict(verified=True, methods=4, procedures=9, initializers=0))
        self.ordinary = {'boom_m5', 'boom_m8'}
        self.constructors = {'boom_m4', 'boom_m9'}
        self.model = dict(verified=True, diagnostic_only=True, provided_Java_methods=0,
                          rows=[dict(UID=i, symbol=f'boom_m{i}', Class=32, descriptor='()V',
                                     Java_implementation_supplied=False, original_Class_SHA256='a' * 64,
                                     original_Code_SHA256=str(i) * 64) for i in (9, 4)])

    def plan(self):
        return M.plan(self.methods, self.patch, self.machine, self.exports,
                      self.ordinary, self.constructors, self.model)

    def test_mixed_methods_with_and_without_diagnostics(self):
        self.methods.reverse()
        self.assertEqual(self.plan(), dict(ordinary_ids=[5, 6], constructor_ids=[4, 7],
                                           ordinary_stops=['boom_m5'], constructor_stops=['boom_m4']))

    def test_disjoint_banks(self):
        self.ordinary.add('boom_m4')
        self.patch['retired'].insert(0, 'boom_m4')
        with self.assertRaises(ValueError):
            self.plan()

    def test_constructor_record_must_match_original(self):
        row = self.model['rows'][1]
        for key in ('Class', 'descriptor', 'original_Class_SHA256', 'original_Code_SHA256'):
            original = row[key]
            row[key] = None
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.plan()
            row[key] = original

    def test_stale_constructor_exports(self):
        self.constructors.remove('boom_m4')
        self.machine['diagnostic_replacements_required'] = ['boom_m5']
        with self.assertRaises(ValueError):
            self.plan()

    def test_constructor_and_ordinary_entries_are_not_interchangeable(self):
        self.methods[0]['name'] = 'next'
        self.patch['additions']['selected_methods']['4']['name'] = 'next'
        with self.assertRaises(ValueError):
            self.plan()

    def test_diagnostic_replacement_cannot_be_omitted(self):
        self.machine['diagnostic_replacements_required'].pop()
        with self.assertRaises(ValueError):
            self.plan()

    def test_machine_must_be_resolved(self):
        self.machine['all_imports_resolved'] = False
        with self.assertRaises(ValueError):
            self.plan()

    def test_unpaired_body_cannot_replace_an_entry(self):
        self.exports.remove('boom_m5_body')
        self.patch['additions']['selected_function_sha256'].pop('boom_m5_body')
        self.machine['original_replay']['procedures'] -= 1
        with self.assertRaises(ValueError):
            self.plan()

    def test_no_duplicate_uid(self):
        self.methods[1] = self.methods[2]
        with self.assertRaises(ValueError):
            self.plan()

    def test_no_additional_java_entry_in_combined_code(self):
        self.exports.add('boom_m22')
        self.patch['additions']['selected_function_sha256']['boom_m22'] = 'a' * 64
        self.machine['original_replay']['procedures'] += 1
        with self.assertRaises(ValueError):
            self.plan()


if __name__ == '__main__':
    unittest.main()
