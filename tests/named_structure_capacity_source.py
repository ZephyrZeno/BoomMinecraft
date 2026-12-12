import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('named_capacity_test', Path(__file__).resolve().parents[1]/'scripts/named-structure-capacity-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class ReferenceSortExtensionTests(unittest.TestCase):
    def setUp(self):
        self.sorts = bytes([1, 1, 1, *range(2, 11)])
        self.ref = lambda raw: dict(path='fixture-only.bin', digest=dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest()))
        self.model = dict(schema='BSPC128_original_type_sorts_v1', type_capacity=12, type_sort_table=self.ref(self.sorts),
                          source_epoch=17, namespace_token=23, maximum_parameter_slots=255,
                          canonical_type_ids=dict(zip(['Object', 'MemberName', 'NativeEntryPoint', *'ZBCSIJFDV'], range(12))))
        self.record = dict(type_id=12, source_sha256='ab'*32, raw_class_name='jdk/proxy1/$Proxy0', hidden=False,
                           class_mirror=dict(type_id=12, flags=0, loader=0, module=65))
        self.qualification = dict(verified=True, policy=6, bytecode_type_verification_complete=True, class_id=12,
                                  original_Class_SHA256='ab'*32, name='jdk/proxy1/$Proxy0', loader=0, module=65)

    def project(self):
        return S.extend_reference_sort(self.model, self.sorts, self.record, self.qualification, self.ref(self.sorts+b'\1'))

    def test_one_reference_tail_preserves_every_existing_identity_and_input(self):
        before = copy.deepcopy(self.model)
        model, sorts = self.project()
        self.assertEqual(sorts, self.sorts+b'\1')
        self.assertEqual(model['type_capacity'], 13)
        self.assertEqual(self.model, before)
        for key in ['canonical_type_ids', 'source_epoch', 'namespace_token', 'maximum_parameter_slots']:
            self.assertEqual(model[key], before[key])

    def test_wrong_complete_output_bytes_fail(self):
        with self.assertRaises(ValueError):
            S.extend_reference_sort(self.model, self.sorts, self.record, self.qualification, self.ref(self.sorts+b'\0'))

    def test_non_tail_or_different_original_identity_fails(self):
        for key, value in [('type_id', 13), ('source_sha256', 'cd'*32), ('raw_class_name', 'other/Class')]:
            old = copy.deepcopy(self.record); self.record[key] = value
            with self.assertRaises(ValueError): self.project()
            self.record = old

    def test_no_unqualified_or_executable_policy_substitution(self):
        for key, value in [('verified', False), ('policy', 0), ('policy', 4), ('bytecode_type_verification_complete', False)]:
            old = copy.deepcopy(self.qualification); self.qualification[key] = value
            with self.assertRaises(ValueError): self.project()
            self.qualification = old

    def test_hidden_or_rebound_loader_module_fails(self):
        self.record['hidden'] = True
        with self.assertRaises(ValueError): self.project()
        self.record['hidden'] = False
        for key, value in [('type_id', 11), ('flags', 2), ('loader', 1), ('module', 0), ('module', 66)]:
            old = copy.deepcopy(self.record['class_mirror']); self.record['class_mirror'][key] = value
            with self.assertRaises(ValueError): self.project()
            self.record['class_mirror'] = old

    def test_corrupt_old_sort_digest_fails(self):
        self.model['type_sort_table']['digest']['sha256'] = '00'*32
        with self.assertRaises(ValueError): self.project()

    def test_noncanonical_primitive_alias_fails(self):
        self.sorts = self.sorts[:-1]+b'\2'
        self.model['type_sort_table'] = self.ref(self.sorts)
        with self.assertRaises(ValueError): self.project()

    def test_bootstrap_lookup_requires_an_exact_unnested_named_reference(self):
        name = 'java/lang/invoke/BoundMethodHandle$Species_LI'
        self.record.update(raw_class_name=name, definition_flags=4, class_data_present=False)
        self.record['class_mirror'].update(module=0, flags=1, raw_access=0x30, superclass=1, major=65)
        self.qualification.update(name=name, policy=8, module=0, lookup_type_id=1, lookup_strong_link_required=True)
        self.assertEqual(self.project()[1], self.sorts+b'\1')
        for data, field, wrong in ((self.record, 'definition_flags', 10), (self.record, 'class_data_present', True),
                                   (self.record['class_mirror'], 'module', 65), (self.record['class_mirror'], 'flags', 0),
                                   (self.qualification, 'lookup_type_id', 2), (self.qualification, 'policy', 6),
                                   (self.qualification, 'lookup_strong_link_required', False)):
            with self.subTest(field=field):
                original, data[field] = data[field], wrong
                with self.assertRaises(ValueError):
                    self.project()
                data[field] = original

    def test_application_reference_tail_requires_its_distinct_structural_profile(self):
        self.record['class_mirror']['loader']=2;self.qualification.update(loader=2,policy=7,module=65)
        model,sorts=self.project();self.assertEqual(model['type_capacity'],13)
        self.assertEqual(sorts,self.sorts+b'\1')
        self.qualification['policy']=6
        with self.assertRaises(ValueError):self.project()


if __name__ == '__main__':
    unittest.main()
