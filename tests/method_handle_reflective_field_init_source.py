"""Portable source/layout/routing checks; not original game execution."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('field_init_tests', ROOT/'scripts/method-handle-reflective-field-init-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def classfile(name, fields, native=False):
    cp = []
    def utf(s):
        b = s.encode('ascii'); cp.append(b'\1'+struct.pack('>H', len(b))+b); return len(cp)
    def cls(s):
        i = utf(s); cp.append(b'\7'+struct.pack('>H', i)); return len(cp)
    own, base = cls(name), cls('java/lang/Object')
    rows = [struct.pack('>4H', f['access'], utf(f['name']), utf(f['descriptor']), 0) for f in fields]
    method = struct.pack('>4H', 0x108, utf('init'), utf('(Ljava/lang/invoke/MemberName;Ljava/lang/Object;)V'), 0) if native else b''
    return (bytes.fromhex('cafebabe00000041')+struct.pack('>H', len(cp)+1)+b''.join(cp)
            +struct.pack('>5H', 0x21, own, base, 0, len(rows))+b''.join(rows)
            +struct.pack('>H', int(native))+method+b'\0\0')


def fixture():
    specs = [
        ('java/lang/reflect/Field', [('clazz','Ljava/lang/Class;'),('type','Ljava/lang/Class;'),
                                   ('slot','I'),('modifiers','I'),('trustedFinal','Z')]),
        ('java/lang/invoke/MemberName', [('clazz','Ljava/lang/Class;'),('method','Ljava/lang/invoke/ResolvedMethodName;'),('flags','I')]),
        ('java/lang/invoke/MethodHandleNatives', [])]
    classes, blobs, layouts, unsafe, records, ranges = [], {}, [], [], [], []
    for cid, (name, fields) in enumerate(specs):
        fields = [dict(name=n, descriptor=d, access=18) for n,d in fields]
        blob = classfile(name, fields, native=cid==2); sha = hashlib.sha256(blob).hexdigest()
        c = dict(id=cid, name=name, access=0x21, fields=fields, method_ids=[47021] if cid==2 else [],
                 origin=dict(loader='bootstrap', source_id='jdk:java.base', sha256=sha))
        classes.append(c); blobs[cid] = blob; shapes = []; offset = 0; refs = 0; first = len(records)
        for slot, field in enumerate(fields):
            ref = field['descriptor'].startswith('L'); width = 8 if ref else 1 if field['descriptor']=='Z' else 4
            shapes.append(dict(member=dict(field, owner=cid, index=slot), offset=offset, storage_bytes=width, reference=ref))
            unsafe.append(dict(field, id=len(unsafe), class_id=cid, field_index=slot, class_sha256=sha, storage_bytes=width, reference=ref))
            records.append(dict(owner=cid, slot=slot, access=18, modifiers=18, field_type=0, unavailable=False, trusted_final=False, UFMP_field=len(records)))
            offset += width; refs += int(ref)
        layouts.append(dict(class_id=cid, source_sha256=sha, diagnostic=None,
                            candidate=dict(payload_bytes=offset, reference_prefix=refs, fields=shapes)))
        ranges.append(dict(type_id=cid, first=first, count=len(records)-first, status=1))
    normal = dict(schema=1, row_bytes=96, range_bytes=16, pool_bytes=192, field_class=0,
                  Field_layout=layouts[0], type_capacity=3, records=records, ranges=ranges)
    return dict(classes=classes, class_files=blobs, layouts=layouts, original_fields=unsafe, normal_fields=normal)


class ReflectiveFieldInitTests(unittest.TestCase):
    def test_original_declaration_and_complete_rows(self):
        m = F.project(**fixture())
        self.assertEqual(m['native']['method'], 47021)
        self.assertEqual(m['reflection_rows'], 8)
        self.assertEqual(m['fields']['java/lang/reflect/Field']['slot']['offset'], 16)
        self.assertTrue(m['no_RMN_allocation'])
        self.assertFalse(m['queried_holder_initialization'])

    def test_wrong_source_bytes_rejected(self):
        args = fixture(); args['class_files'][0] += b'\0'
        with self.assertRaises(ValueError): F.project(**args)

    def test_nonbootstrap_or_generated_core_rejected(self):
        for key, value in [('loader','application'),('source_id','other'),('generated',True)]:
            args = fixture(); args['classes'][0]['origin'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): F.project(**args)

    def test_duplicate_core_id_and_incomplete_bytes_rejected(self):
        args = fixture(); args['class_files'].pop(0)
        with self.assertRaises(ValueError): F.project(**args)
        args = fixture(); args['classes'][1]['id'] = 0
        with self.assertRaises(ValueError): F.project(**args)

    def test_width_and_reference_differences_rejected(self):
        for key, value in [('storage_bytes',4),('reference',False)]:
            args = fixture(); args['layouts'][0]['candidate']['fields'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): F.project(**args)

    def test_reference_outside_gc_prefix_rejected(self):
        args = fixture(); args['layouts'][0]['candidate']['fields'][0]['offset'] = 16
        with self.assertRaises(ValueError): F.project(**args)

    def test_overlapping_fields_rejected(self):
        args = fixture(); args['layouts'][0]['candidate']['fields'][3]['offset'] = 16
        with self.assertRaises(ValueError): F.project(**args)

    def test_duplicate_field64_id_and_wrong_source_rejected(self):
        for key, value in [('id',0),('class_sha256','0'*64)]:
            args = fixture(); args['original_fields'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): F.project(**args)

    def test_missing_field64_rejected(self):
        args = fixture(); args['original_fields'].pop(0)
        with self.assertRaises(ValueError): F.project(**args)

    def test_wrong_normal_field_abi_rejected(self):
        args = fixture(); args['normal_fields']['row_bytes'] = 80
        with self.assertRaises(ValueError): F.project(**args)

    def test_non_dense_or_duplicate_reflection_slot_rejected(self):
        for slot in [1,99]:
            args = fixture(); args['normal_fields']['records'][0]['slot'] = slot
            with self.subTest(slot=slot), self.assertRaises(ValueError): F.project(**args)

    def test_inconsistent_flags_types_and_trusted_status_rejected(self):
        for key, value in [('modifiers',1),('trusted_final',1),('field_type',None)]:
            args = fixture(); args['normal_fields']['records'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): F.project(**args)

    def test_routing_changes_only_one_callback_and_import(self):
        source = ('EXTERN boom_mhn_reflective_init_external:PROC\n.data\n DWORD 47021,4966,1,1\n'
                  ' QWORD OFFSET boom_m47021_native,OFFSET boom_mhn_reflective_init_external,OFFSET boom_trace_method47021\n'
                  ' DWORD 47022,4966,2,1\n QWORD OFFSET other,OFFSET unchanged,OFFSET trace\n')
        result = F.route(source, 47021)
        self.assertEqual(result.replace(F.ROUTE,F.OLD_ROUTE), source)
        for bad in [source+source, source.replace(',1,1\n',',2,1\n'), source.replace('boom_m47021_native','other')]:
            with self.assertRaises(ValueError): F.route(bad, 47021)
        with self.assertRaises(ValueError): F.route(source, 1)

    def test_runtime_contains_no_allocation_or_java_callback(self):
        text, inverse = F.render(F.project(**fixture()))
        self.assertIn('boom_normal_field_pool', text)
        self.assertIn('boom_mhn_reflective_init_external', text)
        self.assertNotIn('boom_object_new', text)
        self.assertNotIn('boom_class_ensure32', text)
        self.assertTrue(inverse['namespace_only_inverse'])

    def test_changed_publication_contract_rejected(self):
        for key, value in [('additional_oop_roots',[1]),('modifier_mask',0),('magic',0)]:
            m = F.project(**fixture()); m[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError): F.render(m)


if __name__ == '__main__': unittest.main()
