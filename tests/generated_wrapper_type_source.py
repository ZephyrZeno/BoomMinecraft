"""Exercise public static wrapper Class reads used by generated proxies."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
import zipfile


spec = importlib.util.spec_from_file_location(
    'test_wrapper_type', Path(__file__).resolve().parents[1]/'scripts/generated-wrapper-type-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class WrapperType(unittest.TestCase):
    def setUp(self):
        self.owner = 'java/lang/Integer'
        self.constants = {7: dict(Field=dict(owner=self.owner, name='TYPE', descriptor=F.DESCRIPTOR))}
        self.uses = {7: [dict(opcode=178), dict(opcode=178)]}
        self.cls = dict(id=6, name=self.owner, origin=dict(loader='bootstrap', source_id='jdk:java.base',
                                                           sha256='a'*64))
        field = dict(name='TYPE', descriptor=F.DESCRIPTOR, access=25)
        self.raw = SimpleNamespace(name=self.owner, access=1, fields=[field])
        self.entry = dict(class_id=6, field_index=0, id=90, reference=True, storage_bytes=8,
                          class_sha256='a'*64, **field)
        self.template = dict(key='generated', parent=dict(source_epoch='epoch'),
                             input=dict(class_file=dict(digest=dict(sha256='b'*64))),
                             provenance=dict(loader='application', module='jdk.proxy2'))
        self.owners = {'boom_class6': 'state.obj', 'boom_s6_0': 'storage.obj'}
        self.objects = list(self.owners.values())

    def read(self):
        return F.declarations(self.constants, self.uses, lambda name: self.cls, lambda cls: self.raw)

    def check(self):
        return F.qualify(self.template, self.read()[7], {(6, 0): self.entry}, self.owners, self.objects)

    def test_read_from_different_module(self):
        result = self.check()
        self.assertEqual(result['initiating_module'], 'jdk.proxy2')
        self.assertEqual(result['defining_module'], 'java.base')
        self.assertTrue(result['normal_static_storage_provided'])
        self.assertEqual(F.binding(result, 'ref'), dict(kind='OriginalStaticField', constant=7,
                         holder=6, declared_slot=0, field_id=90, source_proof='ref', metadata_pointer='/field'))

    def test_non_wrapper_untouched(self):
        self.constants[7]['Field']['owner'] = 'example/Integer'
        self.assertEqual(self.read(), {})

    def test_static_store_forbidden(self):
        self.uses[7].append(dict(opcode=179))
        self.assertRaises(ValueError, self.read)

    def test_different_origin(self):
        self.cls['origin']['loader'] = 'application'
        self.assertRaises(ValueError, self.read)

    def test_field_modifiers(self):
        for value in (9, 17, 26, 28):
            self.raw.fields[0]['access'] = value
            self.assertRaises(ValueError, self.read)

    def test_catalogue_drift(self):
        for key, val in dict(access=9, storage_bytes=4, descriptor='I', reference=False, class_id=7,
                             class_sha256='c'*64, name='OTHER').items():
            before = deepcopy(self.entry)
            self.entry[key] = val
            self.assertRaises(ValueError, self.check)
            self.entry = before

    def test_storage_owner(self):
        self.objects.pop()
        self.assertRaises(ValueError, self.check)
        self.objects += ['storage.obj'] * 2
        self.assertRaises(ValueError, self.check)

    def test_unique_catalogue(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'index.zip'
            for count in (1, 0, 2):
                with zipfile.ZipFile(path, 'w') as archive:
                    archive.writestr('fields.jsonl', (json.dumps(self.entry) + '\n') * count)
                if count == 1:
                    self.assertEqual(F.catalogue(path, self.read()), {(6, 0): self.entry})
                else:
                    self.assertRaises(ValueError, F.catalogue, path, self.read())


if __name__ == '__main__':
    unittest.main()
