"""Exercise the linked entry behind the shared invokeinterface fixture."""
import importlib.util
from pathlib import Path
import struct
import unittest

import named_interface_call_path as fixture


spec = importlib.util.spec_from_file_location('named_entries', Path(__file__).resolve().parents[1] /
                                             'scripts' / 'named-proxy-entries-linked.py')
ENTRIES = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ENTRIES)


class NamedEntries(unittest.TestCase):
    def setUp(self):
        self.image = image = fixture.ProxyCalls()
        image.setUp()
        self.paths = image.project()
        image.image(True)
        image.symbols.update(boom_m301_body=432, boom_mhn_call_target_pool=800)
        image.frames.append((432, 460, 0))
        struct.pack_into('<Bb', image.data, 416, 0xeb, 14)
        struct.pack_into('<4I', image.data, 800, 0x5443484d, 1, 128, 1)
        struct.pack_into('<Q', image.data, 848, image.base+928)
        struct.pack_into('<4I2Q', image.data, 928, 301, 81, 17, 1, image.base+416, 0)
        self.member = dict(method_uid=301, declared_slot=0, access=17, name='query',
                           descriptor='(J)V', Code_SHA256='a'*64)
        self.catalog = dict(schema='ordinary_named_member_catalogue_append_v1',
                            ClassRows64=[dict(type_id=81, first_method_uid=301, declared_method_count=1)],
                            members=[self.member])
        self.directory = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
                              row_bytes=32, rows=[[301, 81, 17, 1, 'boom_m301', None]])

    def verify(self):
        return ENTRIES.verify(self.image, self.image.symbols, self.paths, self.catalog, self.directory)

    def test_shared_target(self):
        proof = self.verify()
        self.assertFalse(proof['execution_inferred'])
        self.assertEqual(len(proof['calls']['calls']), 3)
        self.assertEqual(proof['entries'], [dict(uid=301, name='query', descriptor='(J)V',
                                                 entry=416, body=432, kind='jump', directory_index=0)])

    def test_near_jump(self):
        struct.pack_into('<Bi', self.image.data, 416, 0xe9, 11)
        self.assertEqual(self.verify()['entries'][0]['body'], 432)

    def test_wrong_branch_inside_correct_body(self):
        self.image.data[417] += 1
        self.assertRaises(ValueError, self.verify)

    def test_wrong_unwind_start(self):
        self.image.frames[-1] = (431, 460, 0)
        self.assertRaises(ValueError, self.verify)

    def test_directory_points_to_body_instead_of_entry(self):
        struct.pack_into('<Q', self.image.data, 944, self.image.base + 432)
        self.assertRaises(ValueError, self.verify)

    def test_other_receiver_even_if_both_directories_agree(self):
        self.directory['rows'][0][1] = 82
        struct.pack_into('<I', self.image.data, 932, 82)
        self.assertRaises(ValueError, self.verify)

    def test_duplicate_uid(self):
        self.directory['rows'].append(self.directory['rows'][0].copy())
        struct.pack_into('<I', self.image.data, 812, 2)
        self.image.data[960:992] = self.image.data[928:960]
        self.assertRaises(ValueError, self.verify)

    def test_unrelated_method(self):
        self.directory['rows'][0][0] = 302
        self.assertRaises(ValueError, self.verify)

    def test_multiple_classes_in_single_receiver_append(self):
        self.catalog['ClassRows64'].append(self.catalog['ClassRows64'][0].copy())
        self.assertRaises(ValueError, self.verify)

    def test_slot_mismatch(self):
        self.member['declared_slot'] = 1
        self.assertRaises(ValueError, self.verify)

    def test_incompatible_descriptor(self):
        self.member['descriptor'] = '(I)V'
        self.assertRaises(ValueError, self.verify)

    def test_member_is_not_a_concrete_virtual_implementation(self):
        for flags in (0, 2, 4, 9, 0x101, 0x401):
            with self.subTest(flags=flags):
                self.member['access'] = flags
                self.assertRaises(ValueError, self.verify)

    def test_lost_old_receiver(self):
        self.paths['parent']['tables']['20']['rows'] = [dict(receiver=15, target=99, error=0)]
        self.assertRaises(ValueError, self.verify)

    def test_missing_code(self):
        self.member['Code_SHA256'] = None
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
