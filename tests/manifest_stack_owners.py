"""Verify Manifest source identity across the stack check pass."""
from types import SimpleNamespace
import unittest

import java_stack_budget as fixtures

M = fixtures.load('manifest-stack-owners')


class ManifestStackOwners(unittest.TestCase):
    def setUp(self):
        fixtures_batch = fixtures.Batch()
        fixtures_batch.setUp()
        self.data = {'code': fixtures_batch.method, 'data': fixtures_batch.data,
                     'asm': fixtures.METHOD, 'data-asm': b'.data', 'new-0': b'guarded',
                     'new-None': b'helper'}
        inputs = ['code', 'data']
        plan = M.STACK.assemble(inputs, self.data.__getitem__, lambda i, obj: fixtures.METHOD,
                                fixtures_batch.pair)
        self.plan = dict(plan, verified=True, raw_objects=inputs)
        self.build = dict(objects=plan['objects'].copy(), verified=True, EXE='exe', guard_plan='plan')
        self.image = dict(verified=True, actual_build='build', EXE='exe', linked_object_count=3,
                          complete_named_relocation_closure=True, depth_guards=dict(sites=1))
        self.models = [dict(actual_Code_owners=[dict(object='code', assembly='asm'),
                                                 dict(object='data', assembly='data-asm')])]
        self.files = {'plan': self.plan, 'build': self.build, 'image': self.image}
        self.seen = set()

    def read(self, ref):
        return self.files[ref]

    def checked(self, ref):
        self.seen.add(ref)
        data = self.data[ref]
        return SimpleNamespace(read_bytes=lambda: data)

    def resolve(self):
        return M.resolve(self, 'build', 'image', self.models)

    def test_real_projection_shared_by_two_origins(self):
        self.models *= 2
        raw, rows = self.resolve()
        self.assertEqual(raw, ['code', 'data'])
        self.assertEqual([(r['linked'], r['sites']) for r in rows], [('new-0', 1), ('data', 0)])
        self.assertEqual(self.seen, set(self.data))

    def test_wrong_image_or_missing_relocations(self):
        for change in [dict(actual_build='older'), dict(EXE='another'), dict(depth_guards=dict(sites=2)),
                       dict(complete_named_relocation_closure=False), dict(verified=False)]:
            self.files['image'] = dict(self.image, **change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'verified executable'):
                self.resolve()

    def test_guard_order_must_match_link(self):
        self.build['objects'].reverse()
        with self.assertRaisesRegex(ValueError, 'verified executable'):
            self.resolve()

    def test_guarded_object_cannot_replace_original_identity(self):
        self.models[0]['actual_Code_owners'][0]['object'] = 'new-0'
        with self.assertRaisesRegex(ValueError, 'original slot'):
            self.resolve()

    def test_modified_source_and_policy(self):
        self.data['asm'] = fixtures.METHOD + b'\n'
        with self.assertRaisesRegex(ValueError, 'projection'):
            self.resolve()
        self.data['asm'] = fixtures.METHOD
        self.plan['changes'][0]['policy']['projected_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'projection'):
            self.resolve()

    def test_conflicting_constructor_assembly(self):
        self.models.append(dict(actual_Code_owners=[dict(object='code', assembly='data-asm')]))
        with self.assertRaisesRegex(ValueError, 'Conflicting'):
            self.resolve()

    def test_missing_and_repeated_inputs(self):
        self.models.clear()
        with self.assertRaisesRegex(ValueError, 'No Manifest'):
            self.resolve()
        self.models.append(dict(actual_Code_owners=[dict(object='code', assembly='asm')]))
        self.plan['raw_objects'][1] = self.build['objects'][1] = self.plan['objects'][1] = 'code'
        with self.assertRaisesRegex(ValueError, 'original slot'):
            self.resolve()


if __name__ == '__main__':
    unittest.main()
