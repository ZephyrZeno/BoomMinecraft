"""Source and relocation rejection tests. No game files are required."""
import copy
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location('lookup_capacity_gate',
    Path(__file__).resolve().parents[1]/'scripts/lookup-named-class-capacity-source.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class LookupCapacityTests(unittest.TestCase):
    def test_unchanged_pool_validator_at_both_limits(self):
        original = M.C.original_kernel()
        for limit in (64, 512):
            base, _ = M.C.project_kernel(original, limit)
            projected, proof = M.project_kernel(original, limit)
            self.assertEqual(M.restore(projected, proof), original)
            self.assertEqual(M.C.procedures(base)['hcd6_pool_valid'],
                             M.C.procedures(projected)['hcd6_pool_valid'])
            self.assertNotIn(M.K.ENTRY, base)
            self.assertEqual(projected.count(' call '+M.K.ENTRY+'\n'), 1)

    def test_mixed_proof_and_modified_kernel_fail(self):
        original = M.C.original_kernel()
        new, proof = M.project_kernel(original, 512)
        _, old = M.project_kernel(original, 64)
        with self.assertRaises(ValueError):
            M.restore(new, dict(proof, count=old['count']))
        for src in (new.replace('cmp eax,511', 'cmp eax,512'),
                    new.replace('cmp eax,4095', 'cmp eax,511'),
                    new.replace(' call '+M.K.ENTRY, ' call other')):
            with self.assertRaises(ValueError):
                M.restore(src, proof)

    def setUp(self):
        self.owners = {role: dict(object=role+'.obj') for role in [M.K.KERNEL, M.K.SERVICE]}
        self.pe = dict(verified=True, complete_named_relocation_closure=True, EXE='image',
                       source_qualified_lookup_policy=8, known={M.K.ENTRY: 123})
        def record(role):
            material = dict(verified=True, role=role,
                all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True)
            return dict(verified=True, EXE='image', object=self.owners[role]['object'], materialization=material)
        self.kernel = record(M.K.KERNEL)
        self.kernel['materialization']['external_symbols'] = [M.K.ENTRY]
        self.kernel['pending'] = [[M.K.ENTRY, 123, M.K.KERNEL]]
        self.service = record(M.K.SERVICE)
        self.service['known'] = {M.K.ENTRY: 123}

    def test_current_relocation(self):
        M.verify_link(self.pe, self.kernel, self.service, self.owners)

    def test_stale_or_ambiguous_relocation(self):
        for pending in ([], self.kernel['pending']*2, [[M.K.ENTRY, 124, M.K.KERNEL]],
                        [[M.K.ENTRY, 123, M.K.SERVICE]], [['unrelated', 123, M.K.KERNEL]]):
            with self.subTest(pending=pending), self.assertRaises(ValueError):
                M.verify_link(self.pe, dict(self.kernel, pending=pending), self.service, self.owners)

    def test_stale_owner_or_incomplete_PE(self):
        for target, key, value in [
            (self.service, 'EXE', 'previous'), (self.kernel, 'object', 'unselected.obj'),
            (self.service['known'], M.K.ENTRY, 456), (self.pe, 'source_qualified_lookup_policy', 6),
            (self.pe, 'complete_named_relocation_closure', False),
            (self.kernel['materialization'], 'external_symbols', []),
            (self.service['materialization'], 'verified', False),
        ]:
            before = copy.deepcopy(target[key])
            target[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                M.verify_link(self.pe, self.kernel, self.service, self.owners)
            target[key] = before


if __name__ == '__main__':
    unittest.main()
