"""Check original cached view control flow, object identity and allocation targets."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('key_views', Path(__file__).resolve().parents[1]
                               / 'scripts/original-key-set-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class KeySet(unittest.TestCase):
    def setUp(self):
        desc = '()Ljava/util/Set;'
        self.method = dict(UID=1, name='keySet', descriptor=desc, Class=2, access=1, emitted_PCs=M.PCS.copy(),
                           Code_hex='2ab400034c2bc7000f2a2ab600045ab50003a700042bb0')
        self.fields = [dict(PC=pc, end_PC=pc+3, caller=1, constant=3, opcode=op, map_id=6, label='boom_field_map6',
                            field=dict(owner='Example', name='cache', descriptor=desc[2:]),
                            reference=True, index=1, offset=8, storage_bytes=8) for pc, op in ((1, 180), (15, 181))]
        self.call = dict(caller=1, PC=11, end_PC=14, opcode=182, constant=4, defining_class=2,
                         member=dict(owner='Example', name='createKeySet', descriptor=desc, interface=False),
                         label='boom_batch_call_2_4_182', kind='virtual-dispatch')

    def plan(self):
        return M.plan(self.method, self.fields, self.call)

    def test_source_order(self):
        self.assertEqual([x['PC'] for x in self.plan()], [1, 11, 15])

    def test_entry_view_uses_its_own_factory(self):
        self.method['name'] = 'entrySet'
        self.call['member']['name'] = 'createEntrySet'
        self.assertEqual(self.plan(), [self.fields[0], self.call, self.fields[1]])

    def test_crossed_factories(self):
        for view, factory in (('entrySet', 'createKeySet'), ('keySet', 'createEntrySet'),
                              ('other', 'createOther')):
            self.method['name'] = view
            self.call['member']['name'] = factory
            self.assertRaises(ValueError, self.plan)

    def test_different_entry_owner(self):
        self.method['name'] = 'entrySet'
        self.call['member'].update(owner='Other', name='createEntrySet')
        self.assertRaises(ValueError, self.plan)

    def test_unhandled_control_flow(self):
        for mask in (8, 32, 256, 1024):
            self.method['access'] = 1 | mask
            self.assertRaises(ValueError, self.plan)
        self.method.update(access=1, original_handlers=[dict(start=1, end=14)])
        self.assertRaises(ValueError, self.plan)

    def test_missing_dup_x1(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('5a', '59')
        self.assertRaises(ValueError, self.plan)

    def test_wrong_field(self):
        self.fields[1]['offset'] = 16
        self.assertRaises(ValueError, self.plan)

    def test_other_factory(self):
        self.call['member']['name'] = 'keySet'
        self.assertRaises(ValueError, self.plan)

    def test_inverted_branch(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('c7', 'c6')
        self.assertRaises(ValueError, self.plan)

    def test_overwrite_new_view(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('a70004', 'a70003')
        self.assertRaises(ValueError, self.plan)


class ViewStorage(unittest.TestCase):
    def setUp(self):
        def move(src, dst):
            return '488b8424' + src + '00000048898424' + dst + '000000'

        self.body = bytearray()
        self.spans = {}
        blocks = [move('c0', 'd0'), '488b8c24d0000000488b0048898424d0000000',
                  move('d0', 'c8'), move('c8', 'd0'), '4883bc24d0000000000f8500000000',
                  move('c0', 'd0'), move('c0', 'd8'), '488b8424d8000000488944244048898424d8000000',
                  '488b8424d00000004889442440488b8424d80000004889442448488b44244848898424d0000000'
                  '488b44244048898424d8000000488b44244848898424e0000000',
                  '488b8c24d80000004c8bd8488b8424e0000000498903', 'eb1b', move('c8', 'd0'), '488b8424d0000000']
        for pc, part in zip(M.PCS, blocks, strict=True):
            self.body += bytes.fromhex('c7842400010000') + struct.pack('<I', pc)
            start = len(self.body)
            self.body += bytes.fromhex(part)
            self.spans[pc] = (None, start, len(self.body))
        end = self.spans[6][2]
        struct.pack_into('<i', self.body, end-4, self.spans[18][2] - end)

    def test_view_identity(self):
        M._path(self.body, self.spans)

    def test_wrong_identity(self):
        self.body[self.spans[14][2]-4] ^= 8
        self.assertRaises(ValueError, M._path, self.body, self.spans)

    def test_stale_local(self):
        self.body[self.spans[18][2]-1] = 0
        self.assertRaises(ValueError, M._path, self.body, self.spans)

    def test_redirect_hit(self):
        self.body[self.spans[6][2]-4] ^= 1
        self.assertRaises(ValueError, M._path, self.body, self.spans)

    def test_mismatched_return(self):
        self.body[-4] ^= 8
        self.assertRaises(ValueError, M._path, self.body, self.spans)


class Allocation(unittest.TestCase):
    def setUp(self):
        self.symbols = dict(boom_class7=500, boom_layout7=600)
        self.steps = [dict(caller=1, PC=9, end_PC=12, label=label, call_RVA=address)
                      for label, address in [('boom_class_ensure32', 100), ('boom_object_new', 150)]]
        self.item = dict(caller=1, PC=9, end_PC=12, label='boom_object_new', target_type=7)
        self.code = {88: '488d0d95010000488b542430', 138: '488d15c70100004c8b442430'}

    def at(self, start, size):
        return bytes.fromhex(self.code[start])[:size]

    def verify(self):
        return M.allocations(self, self.symbols, self.steps, [self.item])

    def test_nonzero_pc(self):
        self.assertEqual(self.verify()[0]['new_RVA'], 150)

    def test_misdirected_layout(self):
        self.symbols['boom_layout7'] += 1
        self.assertRaises(ValueError, self.verify)

    def test_misdirected_class(self):
        self.symbols['boom_class7'] += 1
        self.assertRaises(ValueError, self.verify)

    def test_split_calls(self):
        self.steps[1]['PC'] = 11
        self.assertRaises(ValueError, self.verify)

    def test_unchecked_site(self):
        self.steps.append(dict(self.steps[0], PC=15))
        self.assertRaises(ValueError, self.verify)


if __name__ == '__main__':
    unittest.main()
