"""Source-only fixtures: resource discovery is never executable admission."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('resource_body_under_test',
    ROOT / 'scripts/original-resource-body-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
u2 = lambda value: struct.pack('>H', value)
u4 = lambda value: struct.pack('>I', value)


def class_bytes(name, parent, *, body=b'\x01\xb0', access=20, method=True):
    def utf(text):
        blob = text.encode('utf8')
        return b'\x01' + u2(len(blob)) + blob
    pool = [utf(name), b'\x07' + u2(1), utf(parent or 'java/lang/Object'),
            b'\x07' + u2(3), utf('getContents'), utf(F.DESCRIPTOR), utf('Code')]
    methods = b''
    if method:
        attrs = b''
        if body is not None:
            code = u2(1) + u2(1) + u4(len(body)) + body + u2(0) + u2(0)
            attrs = u2(7) + u4(len(code)) + code
        methods = u2(access) + u2(5) + u2(6) + u2(bool(attrs)) + attrs
    return (b'\xca\xfe\xba\xbe' + u2(0) + u2(65) + u2(len(pool) + 1) + b''.join(pool)
        + u2(33) + u2(2) + u2(4 if parent else 0) + u2(0) + u2(0)
        + u2(method) + methods + u2(0))


def fixture(*, body=b'\x01\xb0', access=20, parent='java/util/ResourceBundle'):
    definitions = [(0, None, 'java/lang/Object', '', 'bootstrap'),
        (1, None, 'java/util/ResourceBundle', 'java/lang/Object', 'bootstrap'),
        (7, 43, 'sun/text/resources/Fixture', parent, 'bootstrap'),
        (9, 72, 'sun/text/resources/cldr/ext/Fixture_xx', 'sun/text/resources/Fixture', 'platform')]
    classes, blobs = [], {}
    for cid, uid, name, super_, loader in definitions:
        blob = class_bytes(name, super_, body=body, access=access, method=uid is not None)
        blobs[cid] = blob
        classes.append(dict(id=cid, name=name, superclass=super_ or None, access=33, interfaces=[],
            fields=[], method_ids=[] if uid is None else [uid],
            origin=dict(loader=loader, source_id=F.MODULES[loader],
                sha256=hashlib.sha256(blob).hexdigest(), java_class_major=65)))
    selection = dict(selected_classes=[dict(class_id=row['id']) for row in classes],
                     selected_methods={}, selected_function_sha256={})
    return dict(classes=classes, blobs=blobs, selection=selection)


def qualify(value, **kwargs):
    return F.qualify(value['classes'], value['selection'], lambda cls: value['blobs'][cls['id']], **kwargs)


class ResourceBodyTests(unittest.TestCase):
    def test_complete_explicit_bootstrap_scope_and_unchanged_inputs(self):
        value = fixture()
        before = copy.deepcopy(value)
        result = qualify(value)
        self.assertEqual([row['UID'] for row in result['original_method_roots']], [43])
        self.assertEqual(result['ordinary_compiler_requests'][0]['method_id'], 43)
        self.assertEqual(result['original_method_roots'][0]['original_ResourceBundle_ancestry'],
                         ['sun/text/resources/Fixture', 'java/util/ResourceBundle', 'java/lang/Object'])
        self.assertEqual(value, before)

    def test_platform_scope_is_explicit_and_bootstrap_ancestry_is_still_checked(self):
        value = fixture()
        result = qualify(value, loaders=('bootstrap', 'platform'))
        self.assertEqual([row['UID'] for row in result['original_method_roots']], [43, 72])
        result = qualify(value, loaders=('platform',))
        self.assertEqual([row['UID'] for row in result['original_method_roots']], [72])
        value['blobs'][1] += b'\0'
        with self.assertRaises(ValueError):
            qualify(value, loaders=('platform',))

    def test_arbitrary_original_code_is_retained_without_template_rewrite(self):
        value = fixture(body=b'\0' * 17000 + b'\x01\xb0')
        result = qualify(value)
        root = result['original_method_roots'][0]
        self.assertEqual(root['Code_bytes'], 17002)
        self.assertEqual(root['Code_SHA256'], hashlib.sha256(b'\0' * 17000 + b'\x01\xb0').hexdigest())

    def test_selected_original_body_is_rechecked_then_skipped(self):
        value = fixture()
        root = qualify(value)['original_method_roots'][0]
        fact = dict(class_id=7, name='getContents', descriptor=F.DESCRIPTOR,
                    source_sha256=root['original_Class_SHA256'], code_sha256=root['Code_SHA256'])
        value['selection']['selected_methods']['43'] = fact
        self.assertFalse(qualify(value)['original_method_roots'])
        for key in fact:
            changed = copy.deepcopy(value)
            changed['selection']['selected_methods']['43'][key] = 'different'
            with self.subTest(key=key), self.assertRaises(ValueError):
                qualify(changed)

    def test_absent_class_state_is_explicit_not_silently_pruned(self):
        value = fixture()
        value['selection']['selected_classes'] = []
        self.assertFalse(qualify(value)['original_method_roots'][0]['Class_state_selected'])

    def test_excludes_nonresource_static_native_and_abstract_methods(self):
        for args in (dict(parent='java/lang/Object'), dict(access=28),
                     dict(access=0x104, body=None), dict(access=0x404, body=None)):
            with self.subTest(args=args):
                result = qualify(fixture(**args))
                self.assertFalse(result['original_method_roots'])
                self.assertEqual(len(result['excluded_original_methods']), 1)

    def test_rejects_changed_original_identity(self):
        for key, value in (('generated', True), ('transformed', True),
                           ('source_id', 'jdk:wrong'), ('java_class_major', 64), ('sha256', '0' * 64)):
            changed = fixture()
            changed['classes'][2]['origin'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                qualify(changed)
        changed = fixture()
        changed['blobs'][7] += b'\0'
        with self.assertRaises(ValueError):
            qualify(changed)

    def test_rejects_changed_declarations_and_missing_ancestry(self):
        for key, value in (('superclass', 'java/lang/Object'), ('access', 1),
                           ('interfaces', ['java/util/Set']), ('method_ids', [43, 44])):
            changed = fixture()
            changed['classes'][2][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                qualify(changed)
        changed = fixture()
        changed['classes'] = [row for row in changed['classes'] if row['id'] != 1]
        with self.assertRaises(ValueError):
            qualify(changed)

    def test_rejects_duplicate_catalogue_and_selected_state(self):
        value = fixture()
        value['classes'].append(copy.deepcopy(value['classes'][2]))
        with self.assertRaises(ValueError):
            qualify(value)
        value = fixture()
        value['selection']['selected_classes'].append(dict(class_id=7))
        with self.assertRaises(ValueError):
            qualify(value)

    def test_unselected_body_must_not_already_have_executable_source(self):
        for name in ('boom_m43', 'boom_m43_body'):
            value = fixture()
            value['selection']['selected_function_sha256'][name] = 'a' * 64
            with self.subTest(name=name), self.assertRaises(ValueError):
                qualify(value)

    def test_rejects_invalid_loader_scope(self):
        for loaders in ((), ('application',), ('bootstrap', 'bootstrap'), ['bootstrap']):
            with self.subTest(loaders=loaders), self.assertRaises(ValueError):
                qualify(fixture(), loaders=loaders)

    def test_no_compiler_or_runtime_admission_is_claimed(self):
        result = qualify(fixture())
        self.assertTrue(result['compiler_availability_and_machine_admission_still_required'])
        self.assertEqual(result['new_Java_Code_supplied'], 0)
        self.assertFalse(result['actual_graph_installed'])
        self.assertFalse(result['Native_executed'])
        self.assertFalse(result['full_game_ready'])


if __name__ == '__main__':
    unittest.main()
