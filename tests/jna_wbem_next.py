"""Regression checks for the JNA single-result WMI adapter."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_wbem_next', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-next.py')
N = importlib.util.module_from_spec(spec)
spec.loader.exec_module(N)


class ResultOwnership(unittest.TestCase):
    def setUp(self):
        self.apartment = dict(initialized=1, closed=1, owner=34, drain_thread=34)
        self.query = dict(published=1, thread=34, drain_thread=34)
        self.data = [0x4e574e4a, 1, 128, 4, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 34, 34,
                     0, 1, 2, 2, 0, 0, 1, 1, 1, 1, 0, 1, 0, 1, 0, 0]

    def report(self):
        return N.decode(struct.pack('<32I', *self.data), self.apartment, self.query)

    def empty(self):
        for i in (9, 11, 13, 15, 17, 27, 29):
            self.data[i] = 0
        self.data[16] = 1
        self.data[26] = 1

    def test_one_result(self):
        report = self.report()
        self.assertEqual((report['readbacks'], report['released'], report['returned']), (1, 1, 2))

    def test_unread_before_exit(self):
        self.data[27] = 0
        self.assertEqual(self.report()['released'], 1)

    def test_empty_result(self):
        self.empty()
        self.assertEqual(self.report()['empty'], 1)

    def test_timeout(self):
        self.empty()
        self.data[16] = N.TIMEOUT
        self.data[30] = 1
        self.assertEqual(self.report()['timeouts'], 1)

    def test_failure(self):
        self.empty()
        self.data[16] = 0x80041001
        self.data[26] = 0
        self.data[10] = 1
        self.assertEqual(self.report()['failed'], 1)

    def test_no_query(self):
        self.data[4:] = [0] * 28
        self.assertEqual(self.report()['calls'], 0)

    def test_reject_truncated_report(self):
        with self.assertRaises(ValueError):
            N.decode(bytes(124), self.apartment, self.query)

    def test_unbalanced_ownership(self):
        for index in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 19,
                      20, 21, 22, 23, 24, 25, 26, 28, 29, 31):
            self.data[index] ^= 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.report()
            self.data[index] ^= 1

    def test_wrong_owner(self):
        self.query['thread'] += 1
        with self.assertRaises(ValueError):
            self.report()

    def test_wrong_apartment(self):
        self.apartment['closed'] = 0
        with self.assertRaises(ValueError):
            self.report()

    def test_no_publication(self):
        self.query['published'] = 0
        with self.assertRaises(ValueError):
            self.report()

    def test_success_without_row(self):
        self.empty()
        self.data[16] = 0
        with self.assertRaises(ValueError):
            self.report()

    def test_duplicate_readback(self):
        self.data[27] = 2
        with self.assertRaises(ValueError):
            self.report()

    def test_failed_hresult_with_row(self):
        self.data[16] = 0x80041001
        with self.assertRaises(ValueError):
            self.report()

    def test_timeout_without_counter(self):
        self.empty()
        self.data[16] = N.TIMEOUT
        with self.assertRaises(ValueError):
            self.report()


class ArrayLayout(unittest.TestCase):
    def setUp(self):
        self.model = dict(verified=True, actual_build='test', actual_PE='image', classes={}, layouts={})
        self.linked = dict(verified=True, actual_build='test', actual_PE='image', checked={})

        def field(owner, name, desc, offset, reference=False):
            return dict(member=dict(owner=owner, name=name, descriptor=desc, access=4), offset=offset,
                        storage_bytes=8, reference=reference)

        clean = field(2, 'cleanable', 'LCleanable;', 0, True)
        original = field(3, 'original', '[Lcom/sun/jna/Pointer;', 8, True)
        peer = field(1, 'peer', 'J', 0)
        size = field(2, 'size', 'J', 16)
        self.fields = [clean, original, dict(peer, offset=16), dict(size, offset=24)]
        for i, name, parent, refs, fields in [(1, N.POINTER, 'java/lang/Object', 0, [peer]),
                                              (2, N.MEMORY, N.POINTER, 1, [clean, dict(peer, offset=8), size]),
                                              (3, N.ARRAY, N.MEMORY, 2, self.fields)]:
            loader = 'vanilla-application'
            self.model['classes'][str(i)] = dict(name=name, id=i, superclass=parent,
                                                  origin=dict(loader=loader, sha256=name))
            payload = 8 * len(fields)
            layout = {'class': i, 'fields': fields, 'payload_bytes': payload, 'reference_prefix': refs}
            self.model['layouts'][str(i)] = dict(name=name, candidate=layout, defining_loader=loader, class_id=i,
                                                  source_sha256=name, diagnostic=None, requires_vm_layout_contract=False)
            self.linked['checked'][str(i)] = dict(symbol='boom_layout' + str(i), rva=i,
                                                   header=[0x4f424a43, 2, payload, refs, len(fields)])

    def check(self):
        return N.check_layout(self.model, self.linked)

    def test_subclass_payload(self):
        self.assertEqual(self.check(), dict(array=3, memory=2, pointer=1, peer=16, size=24, payload=32))

    def test_base_class_offset(self):
        self.fields[2]['offset'] = 8
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_reference_prefix(self):
        self.linked['checked']['3']['header'][3] = 1
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_origin(self):
        self.model['layouts']['3']['source_sha256'] = 'different'
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_parent(self):
        self.model['classes']['3']['superclass'] = N.POINTER
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_field_width(self):
        self.fields[3]['storage_bytes'] = 4
        with self.assertRaises(ValueError):
            self.check()


if __name__ == '__main__':
    unittest.main()
