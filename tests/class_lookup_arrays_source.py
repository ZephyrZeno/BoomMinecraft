"""Check array Class identities before emitting the compact lookup index."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'class_lookup_arrays', Path(__file__).resolve().parents[1] / 'scripts/class-lookup-arrays-source.py')
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


class LookupArrays(unittest.TestCase):
    def setUp(self):
        self.modules = [dict(loader=i) for i in range(3)] + [dict(loader=2)]
        self.classes, self.arrays, self.types, self.mirrors = {}, {}, {}, {}
        for i, domain in ((1, 1), (2, 2)):
            loader = A.LOADERS[domain]
            sha = str(i) * 64
            self.classes[i] = dict(name='p/T', origin=dict(loader=loader, sha256=sha))
            self.types[i] = dict(name='p/T', kind=1, source_sha256=sha, defining_loader=loader)
            self.mirrors[i] = dict(loader=domain, module=domain)
        self.types[0] = dict(name='B', kind=0, defining_loader='bootstrap')
        self.mirrors[0] = dict(loader=0, module=0)
        self.array(3, 0, 0, '[B', 'I32', dict(Array='Byte'))
        self.array(4, 0, 3, '[[B', dict(Array='Byte'))
        self.array(5, 1, 1, '[Lp/T;', dict(LinkedObject=1))
        self.array(6, 2, 2, '[Lp/T;', dict(LinkedObject=2))
        self.array(7, 2, 6, '[[Lp/T;', dict(MetadataReference=6))

    def array(self, uid, domain, component, descriptor, operand, stack=None):
        loader = A.LOADERS[domain]
        self.arrays[uid] = dict(id=uid, descriptor=descriptor, defining_loader=loader,
                                component=operand, stack_type=stack or dict(MetadataReference=uid))
        self.types[uid] = dict(kind=3, name=descriptor, defining_loader=loader,
                               parent_component=component)
        self.mirrors[uid] = dict(loader=domain, module=domain, component=component)

    def model(self):
        return A.index(9, self.modules, self.arrays, self.types, self.mirrors, self.classes)

    def test_distinct_class_loaders_and_multidimensional_edges(self):
        model = self.model()
        missing = A.NO_TYPE
        expected = (9, 3, 5, 6, 4, missing, missing, 7, missing, missing)
        self.assertEqual(struct.unpack('<10I', A.packed(model)), expected)
        self.assertEqual(model['provided'], {'bootstrap': 2, 'platform': 1, 'vanilla-application': 2})
        self.assertIn(' DWORD ' + ','.join(map(str, expected)), A.render(model))

    def test_unavailable_array_never_acquires_an_edge(self):
        del self.types[7], self.mirrors[7]
        model = self.model()
        self.assertEqual(model['unavailable'], [7])
        self.assertEqual(model['links'][6], A.NO_TYPE)
        del self.mirrors[6]
        self.assertRaises(ValueError, self.model)

    def test_no_redirect_to_a_different_loader_or_module(self):
        for target, field, value in [
                (self.mirrors[6], 'loader', 1), (self.mirrors[6], 'module', 3),
                (self.mirrors[6], 'component', 1), (self.types[6], 'parent_component', 1),
                (self.types[2], 'source_sha256', 'f' * 64),
                (self.classes[2]['origin'], 'loader', 'platform'),
                (self.modules[2], 'loader', 1)]:
            with self.subTest(field=field):
                old = target[field]
                target[field] = value
                self.assertRaises(ValueError, self.model)
                target[field] = old

    def test_invalid_shape_and_wrong_operand(self):
        for field, value in [('descriptor', '[L;'), ('descriptor', '[Lp.T;'),
                             ('descriptor', '[' * 256 + 'I'), ('component', dict(LinkedObject=2)),
                             ('stack_type', dict(MetadataReference=3))]:
            with self.subTest(field=field, value=value):
                old = self.arrays[7][field]
                self.arrays[7][field] = value
                self.assertRaises(ValueError, self.model)
                self.arrays[7][field] = old
        self.arrays[3]['stack_type'] = dict(Array='Char')
        self.assertRaises(ValueError, self.model)

    def test_missing_primitive_and_duplicate_identity(self):
        other = deepcopy(self.arrays[6])
        self.arrays[8] = dict(other, id=8, stack_type=dict(MetadataReference=8))
        self.assertRaises(ValueError, self.model)
        del self.arrays[8], self.types[3], self.mirrors[3]
        self.assertRaises(ValueError, self.model)

    def test_bounds_and_collision(self):
        for ids in ((0, 0), (0, 2), (0, -1), (True, 0)):
            self.assertRaises(ValueError, A.unique, [dict(id=i) for i in ids], 'id', 2)
        self.assertRaises(ValueError, A.packed, dict(capacity=2, links=[2, A.NO_TYPE]))
        self.assertRaises(ValueError, A.packed, dict(capacity=2, links=[1]))

    def test_integration_preserves_surrounding_sources_once(self):
        model = self.model()
        base = 'prefix\nold\nsuffix\nEND\n'
        new = 'jfn_lookup_builtin_name PROC PRIVATE FRAME\n'
        result = A.integrate(base, 'old\n', new, model)
        self.assertEqual(result, 'prefix\n' + new + 'suffix\n' + A.render(model) + 'END\n')
        self.assertRaises(ValueError, A.integrate, result, new, new, model)
        self.assertRaises(ValueError, A.integrate, 'old\n' + base, 'old\n', new, model)


if __name__ == '__main__':
    unittest.main()
