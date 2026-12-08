"""Dependency provenance checks; no guest Java or linked game execution."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


API = module('generated_provider_roots', ROOT/'scripts/generated-provider-roots-source.py')
FIX = module('generated_provider_fixture', ROOT/'tests/generated_virtual_dispatch_source.py')


class PendingRootsTests(unittest.TestCase):
    def setUp(self):
        self.classes, layouts, self.raw = FIX.fixture()
        projector = FIX.API.VirtualDispatchProjector(self.classes, layouts, lambda row: self.raw[row['id']])
        projection = projector.project(1, 'clear', '()V')
        pending = sorted({row['target'] for row in projection['rows'] if row['target'] is not None})
        self.proof = dict(declaration_uid=projection['resolved_method'], symbolic_owner=1,
            label='boom_test_dispatch', source_opcode=182, complete_ordinary_virtual_dispatch=True,
            abstract_declaration_called_directly=False,
            all_concrete_target_entry_and_body_sources_provided=False,
            missing_target_methods=pending, projection=projection)
        self.emission = dict(schema=1, assembly_emitted=True, bytecode_type_verified=True,
            native_providers_linked=False, runtime_admission_complete=False,
            pending_provider_methods=pending, bindings=[dict(kind='NormalVirtual',
                declaration_uid=projection['resolved_method'], holder=1, label='boom_test_dispatch', source_proof={})])

    def discover(self):
        return API.discover(self.emission, self.classes, lambda row: self.raw[row['id']],
                            read_proof=lambda ref: self.proof)

    def test_roots_preserve_every_original_target_and_code(self):
        result = self.discover()
        self.assertEqual([row['UID'] for row in result['original_method_roots']],
                         self.emission['pending_provider_methods'])
        self.assertTrue(all(row['Code_bytes'] == 1 for row in result['original_method_roots']))
        self.assertFalse(result['transitive_closure_selected'])
        self.assertFalse(result['runtime_admission_complete'])

    def test_omitted_or_duplicate_dependencies_are_rejected(self):
        original = copy.deepcopy(self.emission)
        for pending in [original['pending_provider_methods'][:-1],
                        original['pending_provider_methods'] * 2, [True]]:
            with self.subTest(pending=pending):
                self.emission['pending_provider_methods'] = pending
                with self.assertRaises(ValueError):
                    self.discover()

    def test_non_target_or_fake_provided_claim_is_rejected(self):
        original = copy.deepcopy(self.proof)
        for change in [dict(missing_target_methods=[99999]),
                       dict(all_concrete_target_entry_and_body_sources_provided=True),
                       dict(symbolic_owner=3), dict(label='boom_foreign_dispatch')]:
            self.proof = dict(original, **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.discover()

    def test_original_code_hash_and_class_bytes_are_checked(self):
        original = copy.deepcopy(self.proof)
        self.proof['projection']['target_declarations'][0]['Code_SHA256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'declaration or Code'):
            self.discover()
        self.proof = original
        self.raw[1] += b'changed'
        with self.assertRaisesRegex(ValueError, 'Class bytes'):
            self.discover()

    def test_duplicate_original_method_ownership_is_rejected(self):
        self.classes[2]['method_ids'][0] = self.classes[1]['method_ids'][0]
        with self.assertRaisesRegex(ValueError, 'Unique original method'):
            self.discover()

    def test_native_target_cannot_be_misreported_as_original_java_code(self):
        row = self.classes[1]
        blob = FIX.class_bytes(row['name'], row['superclass'], row['access'],
            [('clear', 0x101), ('secret', 2), ('staticValue', 8), ('abstractValue', 0x401)])
        self.raw[1] = blob
        row['origin']['sha256'] = hashlib.sha256(blob).hexdigest()
        fact = next(f for f in self.proof['projection']['target_declarations'] if f['class_id'] == 1)
        fact.update(Class_SHA256=row['origin']['sha256'], access=0x101, Code_SHA256=None)
        with self.assertRaisesRegex(ValueError, 'separate provider admission'):
            self.discover()

    def test_runtime_success_flags_cannot_enter_build_only_discovery(self):
        self.emission['runtime_admission_complete'] = True
        with self.assertRaisesRegex(ValueError, 'build-only'):
            self.discover()

    def test_empty_pending_set_is_valid_without_invoking_a_provider(self):
        self.emission['pending_provider_methods'] = []
        self.proof['missing_target_methods'] = []
        self.proof['all_concrete_target_entry_and_body_sources_provided'] = True
        self.assertEqual(self.discover()['original_method_roots'], [])

    def test_default_artifact_reader_checks_digest(self):
        self.emission['bindings'][0]['source_proof'] = dict(path=str(__file__),
            digest=dict(size=0, sha256='0' * 64))
        with self.assertRaisesRegex(ValueError, 'Changed source artifact'):
            API.discover(self.emission, self.classes, lambda row: self.raw[row['id']])


if __name__ == '__main__':
    unittest.main()
