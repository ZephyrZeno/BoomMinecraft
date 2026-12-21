"""Reject source or Win64 branch changes in boxed Integer hash caches."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('cached_hash', Path(__file__).resolve().parents[1]
                               / 'scripts/original-cached-hash-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class CachedHash(unittest.TestCase):
    def setUp(self):
        self.method = dict(UID=10, Class=3, name='hashCode', descriptor='()I', access=1,
                           emitted_PCs=M.PCS.copy(), Code_hex='2ab40001c7000e2a2ab60002b80003b500012ab40001b60004ac')
        self.fields = [dict(PC=pc, end_PC=pc+3, caller=10, constant=1, opcode=opcode, label='boom_field_map6',
                            map_id=6, reference=True, storage_bytes=8, offset=8, index=1,
                            field=dict(owner='Property', name='cached', descriptor='Ljava/lang/Integer;'))
                       for pc, opcode in ((1, 180), (15, 181), (19, 180))]

        def call(pc, cp, opcode, owner, name, desc):
            return dict(PC=pc, end_PC=pc+3, constant=cp, opcode=opcode, caller=10, target=cp, kind='selected',
                        label='boom_m'+str(cp), member=dict(owner=owner, name=name, descriptor=desc, interface=False))

        self.calls = [call(9, 2, 182, 'Property', 'compute', '()I'),
                      call(12, 3, 184, 'java/lang/Integer', 'valueOf', '(I)Ljava/lang/Integer;'),
                      call(22, 4, 182, 'java/lang/Integer', 'intValue', '()I')]
        self.calls[0].update(kind='virtual-dispatch', label='boom_batch_call_3_2_182', defining_class=3)

    def project(self):
        return M.project(self.method, self.fields, self.calls)

    def test_original_order(self):
        self.assertEqual([x['PC'] for x in self.project()], [1, 9, 12, 15, 19, 22])

    def test_inverted_condition(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('c700', 'c600')
        self.assertRaises(ValueError, self.project)

    def test_missed_reload(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('000e', '000f')
        self.assertRaises(ValueError, self.project)

    def test_other_field(self):
        self.fields[1]['offset'] = 16
        self.assertRaises(ValueError, self.project)

    def test_recursive_call(self):
        self.calls[0]['target'] = 10
        self.assertRaises(ValueError, self.project)

    def test_other_box(self):
        self.calls[1]['member']['owner'] = 'Example'
        self.assertRaises(ValueError, self.project)

    def test_wrong_unbox(self):
        self.calls[-1]['member']['name'] = 'byteValue'
        self.assertRaises(ValueError, self.project)

    def test_missing_call(self):
        self.calls.pop()
        self.assertRaises(ValueError, self.project)


class CacheBranch(unittest.TestCase):
    def setUp(self):
        def move(src, dst):
            return '488b8424' + src + '00000048898424' + dst + '000000'

        def convert(slot):
            return '488b8424' + slot + '000000488944244048898424' + slot + '000000'

        receiver = move('c0', 'c8')
        field = '488b8c24c8000000'
        load = field + '488b0048898424c8000000'
        blocks = [receiver, load, '4883bc24c8000000000f8500000000', receiver, move('c0', 'd0'),
                  convert('d0'), convert('d0'), field + '4c8bd8488b8424d0000000498903', receiver, load,
                  convert('c8'), '8b8424c8000000']
        self.body, self.spans = bytearray(), {}
        for pc, block in zip(M.PCS, blocks, strict=True):
            self.body.extend(bytes.fromhex('c78424f0000000') + struct.pack('<i', pc))
            at = len(self.body)
            self.body.extend(bytes.fromhex(block))
            self.spans[pc] = None, at, len(self.body)
        end = self.spans[4][2]
        struct.pack_into('<i', self.body, end-4, self.spans[15][2] - end)

    def test_shortcut(self):
        M._check_path(self.body, self.spans)

    def test_wrong_destination(self):
        self.body[self.spans[4][2]-4] ^= 1
        self.assertRaises(ValueError, M._check_path, self.body, self.spans)

    def test_changed_receiver(self):
        self.body[self.spans[7][1]+4] ^= 8
        self.assertRaises(ValueError, M._check_path, self.body, self.spans)

    def test_corrupt_store(self):
        self.body[self.spans[15][2]-1] ^= 1
        self.assertRaises(ValueError, M._check_path, self.body, self.spans)

    def test_incorrect_conversion_slot(self):
        self.body[self.spans[12][1]+4] ^= 8
        self.assertRaises(ValueError, M._check_path, self.body, self.spans)

    def test_return_other_value(self):
        self.body[-4] ^= 8
        self.assertRaises(ValueError, M._check_path, self.body, self.spans)


if __name__ == '__main__':
    unittest.main()
