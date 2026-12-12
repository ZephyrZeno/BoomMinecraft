"""Check original Code, signature and unready-row boundaries of root discovery."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('static_frontier_test_API',
    ROOT / 'scripts/original-static-handle-frontier-source.py')
API = importlib.util.module_from_spec(spec)
spec.loader.exec_module(API)


def fixture(name, method_name, descriptor, *, call=False, target_access=9,
            intrinsic='linkToStatic', control='Ljava/lang/invoke/MemberName;'):
    cp = []
    def add(value):
        cp.append(value)
        return len(cp)
    def utf(text):
        raw = text.encode('utf8')
        return add(b'\1' + struct.pack('>H', len(raw)) + raw)
    def cls(text):
        return add(b'\7' + struct.pack('>H', utf(text)))
    own, parent = cls(name), cls('java/lang/Object')
    mn, md, code_name = utf(method_name), utf(descriptor), utf('Code')
    if call:
        holder = cls('java/lang/invoke/MethodHandle')
        fn = utf(intrinsic)
        fd = utf('(Ljava/lang/Object;' + control + ')Ljava/lang/Object;')
        nt = add(b'\14' + struct.pack('>HH', fn, fd))
        ref = add(b'\12' + struct.pack('>HH', holder, nt))
        code = b'\x2a\x2b\xb8' + struct.pack('>H', ref) + b'\xb0'
    else:
        code = b'\x01\xb0'
    content = struct.pack('>HHI', 2, 2, len(code)) + code + b'\0\0\0\0'
    blob = (b'\xca\xfe\xba\xbe\0\0\0A' + struct.pack('>H', len(cp) + 1) + b''.join(cp)
            + struct.pack('>HHHHHH', 33, own, parent, 0, 0, 1)
            + struct.pack('>HHHHHI', target_access, mn, md, 1, code_name, len(content)) + content + b'\0\0')
    return blob, code


class StaticFrontierTests(unittest.TestCase):
    def setUp(self):
        self.caller_descriptor = '(Ljava/lang/Object;Ljava/lang/invoke/MemberName;)Ljava/lang/Object;'
        self.target_descriptor = '(Ljava/lang/Object;)Ljava/lang/String;'
        a, ac = fixture('p/Caller', 'call', self.caller_descriptor, call=True)
        b, _ = fixture('p/Target', 'create', self.target_descriptor)
        self.blobs = {0: a, 1: b}
        self.classes = [dict(id=cid, name=name, access=33, superclass='java/lang/Object',
            interfaces=[], method_ids=[cid], origin=dict(loader='vanilla-application',
            source_id='fixture', java_class_major=65, sha256=hashlib.sha256(self.blobs[cid]).hexdigest()))
            for cid, name in enumerate(('p/Caller', 'p/Target'))]
        self.selection = dict(selected_methods={'0': dict(class_id=0, name='call',
            descriptor=self.caller_descriptor, source_sha256=self.classes[0]['origin']['sha256'],
            code_sha256=hashlib.sha256(ac).hexdigest())})
        self.directory = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
            row_bytes=32, source_epoch=1, namespace_token=2, original_method_capacity=2,
            original_Class_count=2, rows=[[1, 1, 9, 0, None, None]],
            row_counts=dict(ready=0, pending=0, gap=1))
        self.sites = [dict(caller_UID=0, PC=2, target_UID=1, target_Class=1,
                           raw_argument_count=2, user_argument_count=1)]

    def discover(self):
        return API.discover(self.sites, self.directory, self.selection, self.classes,
                            lambda row: self.blobs[row['id']])

    def test_erased_reference_signature_and_repeated_observations_keep_one_original_root(self):
        self.sites *= 2
        before = copy.deepcopy((self.sites, self.directory, self.selection, self.classes))
        result = self.discover()
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [1])
        self.assertEqual(len(result['original_sites']), 2)
        self.assertFalse(result['actual_graph_installed'])
        self.assertFalse(result['native_observation_attribution_checked_by_this_helper'])
        self.assertEqual(before, (self.sites, self.directory, self.selection, self.classes))

    def test_changed_original_class_or_calling_code_is_rejected(self):
        self.blobs[1] += b'\0'
        with self.assertRaises(ValueError): self.discover()
        self.setUp()
        self.selection['selected_methods']['0']['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError): self.discover()

    def test_pc_and_exact_intrinsic_member_are_required(self):
        self.sites[0]['PC'] = 0
        with self.assertRaises(ValueError): self.discover()
        self.setUp()
        raw, code = fixture('p/Caller', 'call', self.caller_descriptor, call=True, intrinsic='linkToSpecial')
        self.blobs[0] = raw
        self.classes[0]['origin']['sha256'] = hashlib.sha256(raw).hexdigest()
        self.selection['selected_methods']['0'].update(source_sha256=hashlib.sha256(raw).hexdigest(),
            code_sha256=hashlib.sha256(code).hexdigest())
        with self.assertRaises(ValueError): self.discover()

    def test_target_ownership_and_raw_user_counts_cannot_be_relabelled(self):
        for key, value in (('target_Class', 0), ('target_UID', 0),
                           ('raw_argument_count', 1), ('user_argument_count', 0)):
            with self.subTest(key=key):
                self.setUp()
                self.sites[0][key] = value
                with self.assertRaises(ValueError): self.discover()

    def test_ready_row_or_already_selected_target_is_not_a_gap(self):
        self.directory['rows'][0][3:] = [1, 'boom_m1', None]
        self.directory['row_counts'] = dict(ready=1, pending=0, gap=0)
        with self.assertRaises(ValueError): self.discover()
        self.setUp()
        self.selection['selected_methods']['1'] = {}
        with self.assertRaises(ValueError): self.discover()

    def test_pending_row_is_retained_as_a_frontier_without_promotion(self):
        self.directory['rows'][0][3:] = [2, None, 'boom_m1']
        self.directory['row_counts'] = dict(ready=0, pending=1, gap=0)
        result = self.discover()
        self.assertEqual(result['original_sites'][0]['current_target_row'][3], 2)
        self.assertEqual(self.directory['rows'][0][3], 2)

    def test_changed_primitive_signature_or_nonstatic_target_is_rejected(self):
        for descriptor, access in (('(I)Ljava/lang/String;', 9), (self.target_descriptor, 1)):
            with self.subTest(descriptor=descriptor, access=access):
                self.setUp()
                raw, _ = fixture('p/Target', 'create', descriptor, target_access=access)
                self.blobs[1] = raw
                self.classes[1]['origin']['sha256'] = hashlib.sha256(raw).hexdigest()
                self.directory['rows'][0][2] = access
                with self.assertRaises(ValueError): self.discover()

    def test_generated_origin_and_invalid_directory_are_rejected(self):
        self.classes[1]['origin']['generated'] = True
        with self.assertRaises(ValueError): self.discover()
        self.setUp()
        self.directory['row_counts']['gap'] = 0
        with self.assertRaises(ValueError): self.discover()

    def test_trailing_control_is_verified_in_the_original_constant_pool(self):
        raw, code = fixture('p/Caller', 'call', self.caller_descriptor, call=True,
                            control='Ljava/lang/Object;')
        self.blobs[0] = raw
        self.classes[0]['origin']['sha256'] = hashlib.sha256(raw).hexdigest()
        self.selection['selected_methods']['0'].update(source_sha256=hashlib.sha256(raw).hexdigest(),
            code_sha256=hashlib.sha256(code).hexdigest())
        with self.assertRaises(ValueError): self.discover()

    def test_native_or_wrong_source_domain_cannot_become_an_original_java_root(self):
        raw, _ = fixture('p/Target', 'create', self.target_descriptor, target_access=0x109)
        self.blobs[1] = raw
        self.classes[1]['origin']['sha256'] = hashlib.sha256(raw).hexdigest()
        self.directory['rows'][0][2] = 0x109
        with self.assertRaises(ValueError): self.discover()
        self.setUp()
        self.classes[1]['origin']['loader'] = 'mod-loader'
        with self.assertRaises(ValueError): self.discover()

    def test_original_class_version_must_match_its_source_record(self):
        self.classes[1]['origin']['java_class_major'] = 61
        with self.assertRaises(ValueError): self.discover()


if __name__ == '__main__':
    unittest.main()
