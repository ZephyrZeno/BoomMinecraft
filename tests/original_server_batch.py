"""Dependency and machine gates for original server-wide replay."""
from pathlib import Path
import importlib.util
import unittest
from unittest.mock import patch
import hashlib
import json
import tempfile
import zipfile


spec = importlib.util.spec_from_file_location(
    'server_batch', Path(__file__).resolve().parents[1] / 'scripts/original-server-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def method(uid, imports=(), *, owner=1, name='example', **extra):
    return dict(selected=False, request=dict(class_id=owner, method_id=uid, name=name),
                emitted=True, imports=set(imports), bindings={}, handlers=False, access=1) | extra


class BatchPlan(unittest.TestCase):
    def test_priority_brings_dependencies_forward(self):
        deps = {1: set(), 2: {4}, 3: set(), 4: {5}, 5: {4}}
        groups, blocked = M.schedule(deps, {i: {} for i in deps}, {2})
        self.assertEqual(groups[:2], [[4, 5], [2]])
        self.assertEqual(list(M.chunks(groups, 2)), [[4, 5], [2, 1], [3]])
        self.assertFalse(blocked)
        with self.assertRaises(ValueError):
            list(M.chunks(groups, 1))

    def test_blocker_propagates_through_cycles(self):
        deps = {1: {2}, 2: {1, 3}, 3: set(), 4: set(), 5: {4}}
        groups, failed = M.schedule(deps, {i: i == 3 for i in deps}, {1})
        self.assertEqual(failed, {1: 3, 2: 3, 3: 3})
        self.assertEqual(groups, [[4], [5]])

    def test_no_recursion_limit_on_long_dependency_chains(self):
        deps = {i: {i + 1} for i in range(3000)}
        deps[3000] = set()
        groups, blocked = M.schedule(deps, dict.fromkeys(deps, False), {0})
        self.assertFalse(blocked)
        self.assertEqual(groups, [[i] for i in reversed(range(3001))])

    def test_empty_and_exact_boundary(self):
        self.assertEqual(list(M.chunks([], 3)), [])
        self.assertEqual(list(M.chunks([[1], [2, 3]], 3)), [[1, 2, 3]])

    def test_prior_selection_and_stubs_are_distinct(self):
        rows = {1: method(1, ['boom_m2', 'boom_m3', 'boom_trace_method1']),
                2: method(2), 3: method(3, selected=True), 4: method(4, ['boom_m99'])}
        deps, issues, traces = M.dependencies(rows, {1}, {'boom_m3'}, {'boom_m1', 'boom_m99'})
        self.assertEqual(deps, {1: {2}, 2: set(), 4: set()})
        self.assertEqual(issues[4], {'other_method': 'boom_m99'})
        self.assertTrue(rows[1]['retire'])
        self.assertFalse(rows[2]['retire'])
        self.assertEqual(traces, {1: 'boom_trace_method1'})

    def test_known_adapter_without_receiver_proof_is_not_a_direct_call(self):
        rows = {1: method(1, ['boom_virtual'], bindings={'boom_virtual': 'virtual_dispatch'})}
        _, issues, _ = M.dependencies(rows, {1}, {'boom_virtual'}, set())
        self.assertEqual(issues[1], {'virtual_dispatch': 'boom_virtual'})

    def test_nontrivial_runtime_requirements_remain_explicit(self):
        rows = {1: method(1, name='<clinit>', handlers=True, owner=6, access=32),
                2: method(2, emitted=False, failure='not supported'), 3: method(3)}
        _, issues, _ = M.dependencies(rows, {1}, {'boom_m3'}, set())
        self.assertEqual(set(issues[1]), {'class_state', 'initializer_body', 'monitor', 'exception_table'})
        self.assertEqual(issues[2], {'compiler': 'not supported'})
        self.assertIn('existing_provider', issues[3])

    def test_assembly_finds_internal_calls_and_skips_local_labels_and_comments(self):
        asm = (b'boom_m3 PROC\n jmp boom_m3_body\nboom_m3 ENDP\n'
               b'boom_m3_body PROC FRAME\nboom_m3_body_L0:\n call boom_m30 ; boom_m70\n'
               b' lea rax,boom_class9\nboom_m3_body ENDP\n')
        self.assertEqual(M.imports_for(asm, M.SPANS.procedure_spans(asm), 3), {'boom_m30', 'boom_class9'})

    def test_cache_does_not_accept_parent_traversal(self):
        with self.assertRaises(ValueError):
            M.local(dict(path='.boom/../outside.bin'), Path.cwd())

    def test_input_epoch_must_match_before_replay(self):
        with self.assertRaises(ValueError):
            M.check_replay(dict(input_fingerprint='b'), dict(input_fingerprint='a'), [], [], None, None)


class DeferredBatch(unittest.TestCase):
    def test_unready_ids_never_enter_a_machine_pack(self):
        expected = [('candidates', [5, 4]), ('deferred', [1, 2]), ('deferred', [3])]
        self.assertEqual(list(M.jobs('pending', [[5], [4]], {3: 1, 2: 1, 1: 1}, 2)), expected)
        self.assertEqual(list(M.jobs('deferred', [[5], [4]], {3: 1, 2: 1, 1: 1}, 2)), expected[1:])
        self.assertEqual(list(M.jobs('candidates', [[5], [4]], {1: 1}, 2)), expected[:1])

    def test_cycle_with_sibling_edges_is_kept_intact(self):
        deps = {1: {2, 3}, 2: {1, 3}, 3: {2, 4}, 4: set()}
        groups, _ = M.schedule(deps, dict.fromkeys(deps, False), {1})
        self.assertEqual(groups, [[4], [1, 2, 3]])

    def fixture(self, folder, stored):
        member = dict(UID=11, assembly_SHA256=hashlib.sha256(b'one').hexdigest())
        path = folder / 'methods.zip'
        with zipfile.ZipFile(path, 'x') as archive:
            archive.writestr('replay.json', json.dumps(dict(original_methods=[member])))
            archive.writestr('method-11.asm', stored)
        inventory = M.write(folder / 'inventory.json', dict(schema=1))
        receipt = M.write(folder / 'receipt.json', dict(kind='deferred', emitted=1, inventory=inventory,
                                                        artifacts=[M.artifact(path)], **M.FLAGS))
        return receipt, inventory

    def test_deferred_lookup_pins_artifacts_and_generation(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            receipt, inventory = self.fixture(path, b'one')
            self.assertEqual(M.deferred_methods(receipt, inventory, [11])[11][1], b'one')
            with self.assertRaises(ValueError):
                M.deferred_methods(receipt, {}, [11])
            with self.assertRaises(ValueError):
                M.deferred_methods(receipt, inventory, [12])
            (path / 'methods.zip').write_bytes(b'changed')
            with self.assertRaises(ValueError):
                M.deferred_methods(receipt, inventory, [11])

    def test_wrong_assembly_rejected_even_with_current_archive_digest(self):
        with tempfile.TemporaryDirectory() as name:
            receipt, inventory = self.fixture(Path(name), b'two')
            with self.assertRaises(ValueError):
                M.deferred_methods(receipt, inventory, [11])


class ProcedureReview(unittest.TestCase):
    def test_context_guard_preserves_the_original_throw_target(self):
        for space in (b'', b' '):
            old = b'    cmp DWORD PTR [r10],' + space + b'0\n    jne boom_m12_body_throw\n'
            guard = b'    cmp QWORD PTR [r10+16], 0\n    jne boom_m12_body_throw\n'
            digest = hashlib.sha256(old * 2).hexdigest()
            self.assertEqual(M.procedure_delta(12, (old + guard) * 2, digest), ('pending_throwable', 2))
            self.assertEqual(M.procedure_delta(12, old * 2, digest), ('identical', 0))

    def test_extra_code_or_changed_branch_must_be_reviewed(self):
        old = b'    cmp DWORD PTR [r10], 0\n    jne boom_m12_body_throw\n'
        guard = b'    cmp QWORD PTR [r10+16], 0\n    jne boom_m12_body_throw\n'
        for change in (guard + b'    nop\n', guard.replace(b'm12', b'm13'), guard.replace(b'16', b'24')):
            self.assertEqual(M.procedure_delta(12, old + change, hashlib.sha256(old).hexdigest()), ('review', 0))

    def test_guard_removed_or_baseline_missing(self):
        old = b'    cmp DWORD PTR [r10], 0\n    jne boom_m12_body_throw\n'
        guard = b'    cmp QWORD PTR [r10+16], 0\n    jne boom_m12_body_throw\n'
        self.assertEqual(M.procedure_delta(12, old, hashlib.sha256(old + guard).hexdigest()), ('review', 0))
        self.assertEqual(M.procedure_delta(12, old + guard, None), ('review', 0))


class MigratedInputs(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name).resolve()
        self.cache = root / 'new' / '.boom'
        self.temp = root / 'session'
        self.cache.mkdir(parents=True)
        self.temp.mkdir()
        self.source = M.write(self.cache / 'input.json', dict(value=7))
        self.old = dict(self.source, path=str(Path(root.anchor) / 'old' / '.boom' / 'input.json'))
        self.lock = M.write(root / 'lock.json', dict(files=[self.old], fingerprint='same', side='server',
                                                     game_version='1.21.1', java=dict(home='shared')))
        self.catalog = M.write(root / 'catalog.json', dict(input_fingerprint='same', module_snapshot=self.old))

    def test_restore_only_project_paths_without_modifying_original_manifests(self):
        lock, jdk = M.replay_manifests(self.lock, self.catalog, self.cache, self.temp)
        self.assertEqual(M.read(lock)['files'], [self.source])
        self.assertEqual(M.read(lock)['java'], dict(home='shared'))
        self.assertEqual(M.read(jdk)['module_snapshot'], self.source)
        self.assertEqual(M.read(self.lock)['files'], [self.old])
        self.assertEqual(M.read(self.catalog)['module_snapshot'], self.old)

    def replay(self, name):
        folder = self.cache / name
        folder.mkdir()
        _, jdk = M.replay_manifests(self.lock, self.catalog, self.cache, folder)
        path = M.checked(jdk)
        self.assertEqual(path, folder / 'jdk-classes.json')
        self.assertEqual(M.read(jdk)['module_snapshot'], self.source)
        return path

    def test_share_identical_replay_catalogs_without_linking_the_original(self):
        first = self.replay('first')
        second = self.replay('second')
        self.assertTrue(first.samefile(second))
        self.assertFalse(first.samefile(M.checked(self.catalog)))
        self.assertEqual(len(list((self.cache / 'boom-aot' / 'replay-manifests').glob('*.json'))), 1)

    def test_corrupt_catalog_is_skipped_without_overwriting_any_entry(self):
        first = self.replay('first')
        first.write_bytes(b'corrupt')
        second = self.replay('second')
        self.assertFalse(first.samefile(second))
        self.assertEqual(first.read_bytes(), b'corrupt')
        self.assertTrue(second.samefile(self.replay('third')))

    def test_fallback_on_filesystem_without_hardlinks(self):
        shared = self.replay('first')
        with patch.object(Path, 'hardlink_to', side_effect=OSError('unsupported')):
            separate = self.replay('second')
        self.assertFalse(shared.samefile(separate))
        self.assertEqual(shared.read_bytes(), separate.read_bytes())

    def test_existing_session_catalog_is_never_replaced(self):
        folder = self.cache / 'existing'
        folder.mkdir()
        file = folder / 'jdk-classes.json'
        file.write_bytes(b'occupied')
        with self.assertRaises(FileExistsError):
            M.replay_manifests(self.lock, self.catalog, self.cache, folder)
        self.assertEqual(file.read_bytes(), b'occupied')

    def test_content_mismatch_rejected_after_move(self):
        Path(self.source['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            M.replay_manifests(self.lock, self.catalog, self.cache, self.temp)
        self.assertFalse(list(self.temp.iterdir()))

    def test_escaping_or_ambiguous_cache_suffix_rejected(self):
        for name in ('../input.json', 'again/.boom/input.json'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                M.PROVIDER.cache_path(Path(self.cache.anchor) / 'old' / '.boom' / name, self.cache)


class MachineGate(unittest.TestCase):
    def setUp(self):
        self.replay = dict(original_methods=[
            dict(UID=i, bindings=[], deferred_types=[], original_handlers=[]) for i in (1, 2, 3)])
        self.units = [dict(UID=i, exports=[f'boom_m{i}', f'boom_m{i}_body'], imports=[f'boom_m{i+1}'])
                      for i in (1, 2, 3)]

    def test_machine_dependencies_include_preceding_packs(self):
        kept, reasons = M.filter_units(self.replay, self.units, set(), {'boom_m4'})
        self.assertEqual(kept, {1, 2, 3})
        self.assertEqual(reasons, [])

    def test_unresolved_import_blocks_all_callers(self):
        kept, blocked = M.filter_units(self.replay, self.units, set(), set())
        self.assertFalse(kept)
        self.assertEqual([r['blocked_by'] for r in blocked], [3, 3, 3])

    def test_new_runtime_contract_in_recompiled_method(self):
        self.replay['original_methods'][1]['deferred_types'] = [11]
        kept, blocked = M.filter_units(self.replay, self.units, {'boom_m4'}, set())
        self.assertEqual(kept, {3})
        self.assertEqual([r['blocked_by'] for r in blocked], [2, 2])

    def test_duplicate_export_never_replaces_a_real_provider(self):
        with self.assertRaises(ValueError):
            M.filter_units(self.replay, self.units, {'boom_m4', 'boom_m2'}, set())


if __name__ == '__main__':
    unittest.main()
