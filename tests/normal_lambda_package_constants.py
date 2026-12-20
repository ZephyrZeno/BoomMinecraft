"""Bind real generated classfiles with synthetic original loader data."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from normal_lambda_package_instance_source import API, FixtureSources, ROOT, load


C = load('test_package_constants', ROOT / 'scripts/normal-lambda-package-constants.py')


class PackageConstants(unittest.TestCase):
    def setUp(self):
        self.configure(shared=True)

    def configure(self, **kwargs):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / '.boom', prefix='package-cp-')
        self.addCleanup(tmp.cleanup)
        src = self.sources = FixtureSources(Path(tmp.name), **kwargs)
        plan = C.RUNTIME.site(src, src.host, src.constant)
        blob = C.RUNTIME.F.generated_class(plan)
        self.file = Path(tmp.name) / 'operator.class'
        self.file.write_bytes(blob)
        self.record = dict(type_id=17, contract=plan, origin=dict(loader=src.host['origin']['loader']),
                           class_file=API.artifact(self.file), object_constructor=dict(class_id=0))
        self.proof = dict(host_type_id=src.host['id'], interface_type_id=plan['interface']['class_id'],
                          type_ids={'Ljava/lang/Object;': 0, 'Lfixture/Base;': src.target['id']})
        self.normal = dict(verified=True, per_record={'17': self.proof})

    def resolve(self):
        return C.bindings(self.sources, self.record, self.normal)

    def test_single_factory_class_constants(self):
        self.configure(initializer_only=True)
        _, names, facts = self.resolve()
        self.assertEqual(self.record['contract']['rule'], API.RULE)
        self.assertEqual(names['fixture/Base'], self.sources.target['id'])
        self.assertNotIn('fixture/Host', names)
        self.assertTrue(facts)

    def test_symbolic_owner_is_distinct_from_lookup_host(self):
        pool, names, facts = self.resolve()
        self.assertEqual(names, {'java/lang/Object': 0, 'fixture/Base': self.sources.target['id'],
                                 'fixture/Sink': self.proof['interface_type_id'],
                                 self.record['contract']['generated_name']: 17})
        self.assertNotIn('fixture/Host', names)
        self.assertEqual(sum(tag == 7 for tag, *_ in pool['entries']), len(facts))
        self.assertEqual([r['type_id'] for r in facts if r['kind'] == 'generated-self'], [17])

    def test_rejects_different_class_bytes_even_with_fresh_digest(self):
        self.file.write_bytes(self.file.read_bytes() + b'\0')
        self.record['class_file'] = API.artifact(self.file)
        self.assertRaises(ValueError, self.resolve)

    def test_rejects_different_loader(self):
        self.record['origin']['loader'] = 'platform'
        self.assertRaises(ValueError, self.resolve)

    def test_rejects_stale_host_and_interface(self):
        for key in ('host_type_id', 'interface_type_id'):
            self.proof[key] += 1
            self.assertRaises(ValueError, self.resolve)
            self.proof[key] -= 1

    def test_rejects_changed_object_identity(self):
        self.proof['type_ids']['Ljava/lang/Object;'] = self.sources.target['id']
        self.assertRaises(ValueError, self.resolve)

    def test_rejects_host_relabelled_as_implementation(self):
        plan = deepcopy(self.record['contract'])
        plan['implementation_member']['class_id'] = self.sources.host['id']
        self.record['contract'] = plan
        self.assertRaises(ValueError, self.resolve)

    def test_rejects_aliased_generated_type(self):
        self.record['type_id'] = self.sources.target['id']
        self.normal['per_record'][str(self.record['type_id'])] = self.proof
        self.assertRaises(ValueError, self.resolve)


if __name__ == '__main__':
    unittest.main()
