"""Exercise an original platform definition without seeding loader state."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'runtime-module-provider-definition.py'
spec = importlib.util.spec_from_file_location('provider_definition', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def classfile(name, parent=None, service=None, access=33):
    names = [n for n in (name, parent, service) if n]
    data = struct.pack('>IHHH', 0xcafebabe, 0, 65, 1 + 2 * len(names))
    for i, text in enumerate(names):
        data += struct.pack('>BH', 1, len(text)) + text.encode('ascii') + struct.pack('>BH', 7, 2 * i + 1)
    data += struct.pack('>4H', access, 2, 4 if parent else 0, int(bool(service)))
    return data + (b'\x00\x06' if service else b'') + bytes(6)


def item(cid, loader, name, data, offset):
    return dict(class_id=cid, loader=loader, name=name, length=len(data), offset=offset,
                FNV64=M.M.B.fnv64(data), original_sha256=hashlib.sha256(data).hexdigest(),
                source_id='jdk:test')


class Provider(unittest.TestCase):
    def setUp(self):
        obj, service, name = 'java/lang/Object', 'api/Service', 'pkg/Provider'
        self.raw = classfile(name, obj, service)
        self.item = item(3, 1, name, self.raw, 0)
        self.blob = b''
        items = []
        for cid, loader, text, data in [(1, 0, obj, classfile(obj)),
                                        (2, 0, service, classfile(service, obj, access=0x601)),
                                        (4, 2, 'app/App', classfile('app/App', obj))]:
            self.blob += bytes(-len(self.blob) % 8)
            items.append(item(cid, loader, text, data, len(self.blob)))
            self.blob += data
        self.packed = b''.join(struct.pack('<4I3Q', r['class_id'], r['loader'], r['length'], 1,
                                            r['FNV64'], r['offset'], 0) for r in items)
        self.book = dict(classes=items, type_capacity=9, row_count=3, Source_epoch=5, Source_only=True,
                         coverage=[0, 0, 0], original_classes_defined=False)
        rows = [dict(class_id=r['class_id'], name=r['name'], defining_loader=r['loader'],
                     original_Class_SHA256=r['original_sha256'], matcher_index=i, dependencies=[],
                     dependency_count=0, dependency_first=0, definition_state_initialized=False)
                for i, r in enumerate(items)]
        self.definition = dict(rows=rows, dependencies=[], loader_count=3,
                               Source_epoch=5, type_capacity=9, name_capacity=9)
        self.archive = dict(Source_epoch=5, rows=[dict(class_id=4, matcher_index=2, definition_index=2)])
        target = dict(class_id=3, loader=1, module=2, name_id=7, name=name,
                      original_Class_SHA256=self.item['original_sha256'])
        self.query = dict(Source_epoch=5, type_capacity=9, name_capacity=9, verified=True,
                          source_id='jdk:test', candidate_class_ids=[3], rows=[target],
                          coverage_changed=False, service_class_id=2)
        self.row = dict(target, defining_loader=1, PD_alias_owner=3, policy=1, original_Class_access=33,
                        parent=1, dependencies=[1, 2], dependency_count=2, original_interface=False,
                        definition_state_initialized=False)

    def append(self):
        return M.append(self.definition, self.book, self.packed, self.blob, self.archive,
                        self.query, self.row, self.item, self.raw)

    def test_insertion_reindexes_old_app_and_keeps_epoch(self):
        old = copy.deepcopy(dict(definition=self.definition, book=self.book, archive=self.archive))
        definition, book, packed, data, archive = self.append()
        self.assertEqual(archive['rows'], [dict(class_id=4, matcher_index=3, definition_index=3)])
        self.assertEqual(book['Source_epoch'], 5)
        self.assertEqual(data[:len(self.blob)], self.blob)
        self.assertEqual(data[book['classes'][2]['offset']:], self.raw)
        self.assertEqual(definition['dependencies'], [1, 2])
        self.assertEqual(len(packed), 4 * 40)
        for key in ('definition', 'book', 'archive'):
            self.assertEqual(getattr(self, key), old[key])

    def test_stale_archive_index(self):
        self.archive['rows'][0]['matcher_index'] = 1
        with self.assertRaises(ValueError):
            self.append()

    def test_inconsistent_source_or_loader(self):
        for patch in (dict(loader=2), dict(module=3), dict(original_Class_SHA256='changed')):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                self.query['rows'][0] = dict(self.row, **patch)
                self.append()

    def test_no_predefined_class_or_changed_protection_domain(self):
        for patch in (dict(definition_state_initialized=True), dict(PD_alias_owner=4), dict(policy=3)):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                self.row.update(definition_state_initialized=False, PD_alias_owner=3, policy=1)
                self.row.update(patch)
                self.append()

    def test_must_use_real_bootstrap_service(self):
        self.row['dependencies'] = [1, 4]
        with self.assertRaises(ValueError):
            self.append()

    def test_registered_provider_only(self):
        self.query['candidate_class_ids'].clear()
        with self.assertRaises(ValueError):
            self.append()

    def test_changed_prior_bytes(self):
        self.blob = b'x' + self.blob[1:]
        with self.assertRaises(ValueError):
            self.append()


if __name__ == '__main__':
    unittest.main()
