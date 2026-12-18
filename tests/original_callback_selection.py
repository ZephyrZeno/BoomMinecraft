"""Original interface callback subsets keep all receiver rows and mutual dependencies."""
import copy
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location('callback_selection', Path(__file__).resolve().parents[1]
                               / 'scripts' / 'original-callback-selection.py')
C = module_from_spec(spec)
spec.loader.exec_module(C)


class CallbackSelection(unittest.TestCase):
    def setUp(self):
        image = dict(verified=True, actual_build='build', actual_PE='image')
        self.selection = dict(selected_classes=[dict(class_id=9, source_sha256='a' * 64)],
                              selected_methods={}, dispatch_rows_pruned=False)
        self.callbacks = dict(**image, receiver_pruning=False, execution_inferred=False,
                              requests=[], stubs={}, observed_method=1)
        self.replay = dict(**image, failed_methods=[], original_methods=[])
        self.machine = dict(**image, units=[], complete_COFF_equal=True, diagnostic_replacements_required=[],
                            assembly_emitted=0, available_imports=['heap'], absent_imports=['field'],
                            diagnostic_imports=['boom_m999'])
        for uid, deps in enumerate([['heap', 'boom_m2'], ['boom_m1_body'], ['field'],
                                    ['boom_m3'], ['boom_m999'], ['boom_m4', 'boom_m5']], 1):
            cid = 10 if uid == 2 else 9
            descriptor, code = '()V', hashlib.sha256(b'\xb1').hexdigest()
            entry = f'boom_m{uid}'
            self.callbacks['requests'].append(dict(method_id=uid, class_id=cid, class_sha256='a' * 64,
                                                   name='run', descriptor=descriptor, code_sha256=code))
            self.callbacks['stubs'][entry] = uid + 90
            assembly = dict(digest=dict(sha256='b' * 64))
            self.replay['original_methods'].append(dict(UID=uid, Class=cid, access=1, name='run',
                                                        descriptor=descriptor, Class_SHA256='a' * 64,
                                                        Code_hex='b1', Code_SHA256=code, assembly_SHA256='b' * 64))
            self.machine['assembly_emitted'] += 1
            self.machine['diagnostic_replacements_required'].append(entry)
            self.machine['units'].append(dict(UID=uid, assembly=assembly, canonical_assembly=copy.deepcopy(assembly),
                                              exports=[entry, entry + '_body'], imports=deps, complete_COFF_equal=True))

    def plan(self):
        return C.plan(self.selection, self.callbacks, self.replay, self.machine)

    def test_recursion_and_transitive_missing_dependencies(self):
        result = self.plan()
        self.assertEqual(result['methods'], [1, 2])
        self.assertEqual(result['deferred_handles'], [2])
        self.assertEqual(result['missing'], {3: ['field'], 4: ['boom_m3'], 5: ['boom_m999'],
                                             6: ['boom_m4', 'boom_m5']})
        self.assertEqual(result['retired_symbols'], ['boom_m1', 'boom_m2'])
        self.assertFalse(result['execution_inferred'])

    def test_missing_dependency_on_a_cycle(self):
        self.machine['units'][1]['imports'].append('boom_m6')
        self.assertRaisesRegex(ValueError, 'observed callback', self.plan)

    def test_incomplete_or_ambiguous_imports(self):
        self.machine['available_imports'].append('field')
        self.assertRaisesRegex(ValueError, 'classification', self.plan)
        self.machine['available_imports'].clear()
        self.assertRaisesRegex(ValueError, 'classification', self.plan)

    def test_rejects_repeated_or_omitted_units(self):
        self.machine['units'].append(self.machine['units'][0])
        self.assertRaisesRegex(ValueError, 'Duplicate', self.plan)
        self.machine['units'] = self.machine['units'][:-2]
        self.assertRaisesRegex(ValueError, 'Incomplete', self.plan)

    def test_rejects_different_build(self):
        self.replay['actual_PE'] = 'other'
        self.assertRaisesRegex(ValueError, 'same build', self.plan)

    def test_assembly_witness_must_match(self):
        self.machine['units'][3]['assembly']['digest']['sha256'] = 'c' * 64
        self.assertRaisesRegex(ValueError, 'assembly', self.plan)

    def test_code_and_flags_must_match(self):
        method = self.replay['original_methods'][0]
        for change in (dict(Code_hex='00'), dict(access=9), dict(access=0x101), dict(name='changed')):
            old = method.copy()
            method.update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'instance Code'):
                self.plan()
            method.update(old)

    def test_all_pending_stops_remain_accounted_for(self):
        del self.callbacks['stubs']['boom_m6']
        self.assertRaisesRegex(ValueError, 'replacement set', self.plan)


if __name__ == '__main__':
    unittest.main()
