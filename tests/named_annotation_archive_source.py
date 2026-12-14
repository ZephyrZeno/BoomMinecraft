"""Exercise both independent index shifts during original annotation intake."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest

path = Path(__file__).resolve().parents[1] / 'scripts' / 'named-annotation-archive-source.py'
spec = importlib.util.spec_from_file_location('test_named_annotation', path)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


class AnnotationArchive(unittest.TestCase):
    def setUp(self):
        data = bytes(range(28))
        name, package = 'first/Example', 'first'
        names = (name.replace('/', '.') + package).encode('utf-16-le')
        sha, fnv = A.digest(data), A.L.B.fnv64(data)
        old = dict(class_id=7, name=name, defining_loader=2, original_Class_SHA256=sha, name_id=4,
                   parent=A.MAX, dependency_first=0, dependency_count=0, dependencies=[], policy=1,
                   matcher_index=0, definition_state_initialized=False)
        self.definition = dict(Source_epoch=11, type_capacity=10, loader_count=3, rows=[old], dependencies=[])
        match = dict(class_id=7, name=name, loader=2, length=len(data), FNV64=fnv, original_sha256=sha,
                     source_id='first.jar', offset=0)
        self.book = dict(Source_epoch=11, Source_only=True, coverage=[0, 0, 0], original_classes_defined=False,
                         classes=[match], type_capacity=10, row_count=1)
        self.blob = data
        self.packed = struct.pack('<4I3Q', 7, 2, len(data), 1, fnv, 0, 0)
        row = dict(loader=2, name_id=4, class_id=7, origin_index=0, parent=A.MAX, dependency_first=0,
                   dependency_count=0, definition_index=0, name_offset=0, name_length=len(name),
                   package_offset=len(name), package_length=len(package), byte_offset=0, byte_length=len(data),
                   matcher_index=0, internal_name=name, original_Class_SHA256=sha)
        self.archive = dict(Source_epoch=11, origins=[dict(index=0, source_id='first.jar')],
                            dependencies=[], rows=[row], UTF16_units=len(names) // 2)
        self.names = names
        self.raw = b'annotation-bytes'
        self.new = dict(old, name='new/Marker', name_id=8, class_id=3, original_interface=True,
                        original_Class_SHA256=A.digest(self.raw), dependencies=[7], dependency_count=1,
                        module=2, runtime_package=32)
        self.origin = dict(index=1, source_id='new.jar', loader=2, manifest_pool_symbol='new_pool')

    def apply(self, epoch=12):
        return A.insert(self.definition, self.book, self.packed, self.blob, self.archive, self.names,
                        self.new, self.raw, self.origin, epoch)

    def test_new_smaller_class_id_and_shorter_byte_sequence(self):
        initial = copy.deepcopy((self.definition, self.archive, self.book))
        dm, book, packed, blob, archive, names = self.apply()
        self.assertEqual(initial, (self.definition, self.archive, self.book))
        self.assertEqual([r['class_id'] for r in dm['rows']], [3, 7])
        self.assertEqual([r['class_id'] for r in book['classes']], [3, 7])
        self.assertEqual([r['class_id'] for r in archive['rows']], [7, 3])
        self.assertEqual([(r['definition_index'], r['matcher_index']) for r in archive['rows']], [(1, 1), (0, 0)])
        self.assertEqual(blob, self.blob + bytes(4) + self.raw)
        self.assertEqual(names, self.names + 'new.Markernew'.encode('utf-16-le'))
        self.assertEqual(dm['dependencies'], [7])
        self.assertEqual(archive['dependencies'], [7])
        self.assertEqual(A.L.validate_matcher(book, packed, blob), {3: 0, 7: 1})
        self.assertFalse(dm['rows'][0]['definition_state_initialized'])

    def test_definition_moves_independently_of_matcher(self):
        self.raw *= 2
        self.new['original_Class_SHA256'] = A.digest(self.raw)
        archive = self.apply()[4]
        self.assertEqual([(r['definition_index'], r['matcher_index']) for r in archive['rows']], [(1, 0), (0, 1)])

    def test_rejects_invalid_retained_joins(self):
        for key in ('definition_index', 'matcher_index', 'dependency_count', 'name_length',
                    'package_offset', 'byte_offset', 'byte_length', 'origin_index'):
            with self.subTest(key=key):
                item = self.archive['rows'][0]
                item[key] += 1
                with self.assertRaises(ValueError):
                    self.apply()
                item[key] -= 1
        self.archive['origins'][0]['source_id'] = 'other.jar'
        with self.assertRaises(ValueError):
            self.apply()

    def test_changed_blob_and_directory_rejected(self):
        self.blob = bytes(len(self.blob))
        with self.assertRaises(ValueError):
            self.apply()
        self.blob = bytes(range(28))
        self.packed = self.packed[:-1] + b'\x01'
        with self.assertRaises(ValueError):
            self.apply()

    def test_invalid_definition_or_reused_epoch(self):
        with self.assertRaises(ValueError):
            self.apply(11)
        for key, value in (('policy', 7), ('class_id', 7), ('parent', 7), ('dependencies', [8]),
                           ('definition_state_initialized', True), ('original_Class_SHA256', '0' * 64)):
            with self.subTest(key=key):
                before = self.new[key]
                self.new[key] = value
                with self.assertRaises(ValueError):
                    self.apply()
                self.new[key] = before
