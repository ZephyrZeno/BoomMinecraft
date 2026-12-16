"""Check mixed dispatch and static helpers without any game files."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-mixed-call-path.py'
spec = importlib.util.spec_from_file_location('test_mixed_calls', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class MixedCalls(unittest.TestCase):
    def setUp(self):
        host = ClassFile('Host', 1, [(10, 'start', '()V', 1, '2a b60001 2a b80002 b1'),
                                     (11, 'prepare', '()V', 1, 'b1')])
        helper = ClassFile('Helper', 2, [(20, 'run', '(LTask;)V', 9, '2a b900030100 b1')])
        task = ClassFile('Task', 3, [(30, 'run', '()V', 1025, None)])
        task.access = task.cls['access'] = 0x601
        self.files = {c.name: c for c in (host, helper, task)}
        self.classes = {c.cls['id']: c.cls for c in self.files.values()}
        host.refs[1] = dict(owner='Host', name='prepare', descriptor='()V', interface=False)
        host.refs[2] = dict(owner='Helper', name='run', descriptor='(LTask;)V', interface=False)
        helper.refs[3] = dict(owner='Task', name='run', descriptor='()V', interface=True)
        self.previous = dict(dispatch_rows_pruned=False, selected_methods={'11': host.selection(1)})
        root, _, _ = M.BATCH._method(self, host.cls, 0, self.previous['selected_methods'])
        self.batch = dict(M.BATCH.discover_roots(self, self.previous, [root]), dispatch_rows_pruned=False)
        self.selected = dict(deepcopy(self.previous), selected_dispatch_sites={})
        self.methods = []
        for f, cp, opcode, target, pcs in [(host, 1, 182, 11, [0, 1, 4, 5, 8]),
                                           (helper, 3, 185, 30, [0, 1, 6])]:
            cid, uid = f.cls['id'], f.cls['method_ids'][0]
            selected = self.selected['selected_methods'][str(uid)] = f.selection(0)
            label = f'boom_batch_call_{cid}_{cp}_{opcode}'
            binding = dict(label=label, caller_class=cid, constant=cp, opcode=opcode,
                           resolved_method=target, descriptor='()V', dispatch={'interface': opcode == 185})
            digest = selected['source_sha256']
            self.selected['selected_dispatch_sites'][label] = dict(
                binding, class_sha256=digest, caller_methods=[uid], table=cp, diagnostic=None)
            self.methods.append(dict(Class=cid, UID=uid, Class_SHA256=digest, emitted_PCs=pcs,
                                     Code_hex=f.bodies[0].hex(), Code_SHA256=selected['code_sha256'],
                                     bindings=[dict(binding, kind='virtual_dispatch', caller_method=uid)]))

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def raw(self, cls):
        return self.files[cls['name']]

    def qualify(self):
        return M.qualify(self, self.previous, self.selected, self.batch, self.methods)

    def test_virtual_static_and_interface_in_source_order(self):
        self.batch['calls'].reverse()
        rows = self.qualify()
        self.assertEqual([(r['caller'], r['PC'], r['end_PC'], r['label']) for r in rows],
                         [(10, 1, 4, 'boom_batch_call_1_1_182'), (10, 5, 8, 'boom_m20'),
                          (20, 1, 6, 'boom_batch_call_2_3_185')])

    def test_static_target_mismatch(self):
        self.batch['calls'][1]['target'] = 11
        self.assertRaises(ValueError, self.qualify)

    def test_incomplete_static_pc_span(self):
        self.methods[0]['emitted_PCs'].remove(8)
        self.assertRaises(ValueError, self.qualify)

    def test_changed_helper(self):
        self.selected['selected_methods']['20']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.qualify)

    def test_omitted_interface_invocation(self):
        self.batch['calls'].pop()
        self.methods[1]['bindings'].clear()
        self.assertRaises(ValueError, self.qualify)

    def test_repeated_call_position(self):
        self.batch['calls'].append(deepcopy(self.batch['calls'][1]))
        self.assertRaises(ValueError, self.qualify)

    def test_unselected_helper(self):
        del self.selected['selected_methods']['20']
        self.assertRaises(ValueError, self.qualify)


class StaticEntry(unittest.TestCase):
    def setUp(self):
        self.symbols = dict(boom_m20=4096, boom_m20_body=4800, boom_class2=9000, boom_class_ensure32=3000)
        self.code = bytearray.fromhex(
            '4883ec48 48894c2430 4889542438 488d0d 00000000 488b542430 e8 00000000 '
            '85c0 7404 33c0 eb0f 488b4c2430 488b542438 e8 00000000 4883c448 c3')
        for pos, target in [(17, 9000), (27, 3000), (50, 4800)]:
            struct.pack_into('<i', self.code, pos, target - (4096 + pos + 4))
        self.flags = 0x60000000

    def virtual_section(self, start, length):
        return {'flags': self.flags}

    def at(self, start, length):
        self.assertEqual((start, length), (4096, len(self.code)))
        return bytes(self.code)

    def check(self):
        return M.static_entry(self, self.symbols, {4096: 4155, 4800: 5000},
                              dict(target=20, owner=2, label='boom_m20'))

    def test_initialization_before_body(self):
        self.assertEqual(self.check(), dict(entry=4096, body=4800, owner=9000, ensure=3000))

    def test_wrong_owner_call_branch_or_body(self):
        for index in (17, 27, 33, 38, 50):
            with self.subTest(index=index):
                self.code[index] ^= 1
                self.assertRaises(ValueError, self.check)
                self.code[index] ^= 1

    def test_writable_entry(self):
        self.flags |= 0x80000000
        self.assertRaises(ValueError, self.check)
