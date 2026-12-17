"""The final image must call the counted WMI selector and retire rejected statements."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('wql_linked', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-query-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    def __init__(self):
        self.raw = bytearray(8192)
        self.flags = {256: 0x60000000, 4096: 0x40000000}

    def virtual_section(self, address, size):
        return dict(flags=self.flags[address])

    def at(self, address, size):
        return bytes(self.raw[address:address+size])

    def put(self, address, data):
        self.raw[address:address + len(data)] = data

    def rel(self, end, target):
        self.put(end - 4, struct.pack('<i', target - end))


class LinkedQuery(unittest.TestCase):
    def setUp(self):
        self.image = image = Image()
        self.symbols = dict(boom_jna_wbem_query_report=6000, SysStringLen=2048)
        self.owner = dict(role='JNA-Context32-shared-library', runtime_functions=[[400, 1100, 5008]],
                          all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized=True,
                          sections=[dict(section=name, rva=base, bytes=1024, all_bytes_and_named_targets_exact=True)
                                    for name, base in (('.text$mn', 256), ('.rdata', 4096))])
        texts = ['A' * 39, 'B' * 87, 'C' * 81]
        self.policy = dict(language='WQL', flags=48, statements=texts)
        for i, text in enumerate(texts):
            image.put(4096 + 200*i, (text + '\0').encode('utf-16-le'))
        image.put(6000, struct.pack('<4I', 0x58514e4a, 1, 112, 20))
        image.put(256, bytes.fromhex(
            '4885c9744b83fa27741981fa57000000741a81fa510000007536'
            '4c8d0500000000eb104c8d0500000000eb074c8d0500000000'
            '4533c9430fb7044866423b0449750e41ffc1443bca72ecb801000000c333c0c3'))
        for offset, target in ((33, 4496), (42, 4096), (51, 4296)):
            image.rel(256+offset, target)
        image.put(594, bytes.fromhex(
            '0f8500000000c705000000000a000000488b4c2440e8000000008bd0488b4c2440'
            'e80000000085c00f8400000000ff0500000000c705000000000b000000'))
        for end, target in ((600, 980), (620, 2048), (632, 256), (640, 980), (646, 6100)):
            image.rel(end, target)
        for at in (602, 648):
            image.put(at, struct.pack('<i', 6108 - (at + 8)))

    def verify(self):
        return M.verify(self.image, self.symbols, self.owner, self.policy)

    def refuse(self):
        with self.assertRaises(ValueError):
            self.verify()

    def test_current_addresses(self):
        result = self.verify()
        self.assertEqual(result['statements'], [4096, 4296, 4496])
        self.assertEqual((result['selector'], result['call'], result['reject']), (256, 627, 980))
        self.assertFalse(result['execution_inferred'])

    def test_crossed_memory_addresses(self):
        self.image.rel(256+33, 4296)
        self.image.rel(256+51, 4496)
        self.refuse()

    def test_changed_comparison(self):
        self.image.raw[256+65] ^= 1
        self.refuse()

    def test_different_length(self):
        self.image.raw[256+12] -= 1
        self.refuse()

    def test_nonzero_terminator(self):
        self.image.raw[4296+174] = 1
        self.refuse()

    def test_mutable_statement(self):
        self.image.flags[4096] |= 0x80000000
        self.refuse()

    def test_duplicate_selector(self):
        self.image.put(1150, self.image.at(256, 83))
        self.refuse()

    def test_wrong_length_import(self):
        self.image.rel(620, 2050)
        self.refuse()

    def test_disconnected_matcher(self):
        self.image.rel(632, 257)
        self.refuse()

    def test_different_bstr(self):
        self.image.raw[626] = 0x48
        self.refuse()

    def test_rejection_falls_through(self):
        self.image.rel(640, 640)
        self.refuse()

    def test_rejection_outside_function(self):
        self.image.rel(600, 1132)
        self.image.rel(640, 1132)
        self.refuse()

    def test_counter_redirected(self):
        self.image.rel(646, 6108)
        self.refuse()

    def test_changed_stage(self):
        self.image.raw[652] = 12
        self.refuse()

    def test_stale_report(self):
        self.image.raw[6100] = 1
        self.refuse()


if __name__ == '__main__':
    unittest.main()
