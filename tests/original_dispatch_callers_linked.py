"""Exercise source-PC and linked-adapter checks without a game installation."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'linked_dispatch', Path(__file__).resolve().parents[1] / 'scripts/original-dispatch-callers-linked.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


class DispatchCallers(unittest.TestCase):
    def setUp(self):
        # Two uses of one interface constant and a different virtual call in between.
        code = bytes.fromhex('b900070100 b60002 b900070100 b1')
        digest = sha256(code).hexdigest()
        self.method = dict(Class=12, UID=31, Class_SHA256='a' * 64, Code_SHA256=digest,
                           Code_hex=code.hex(), emitted_PCs=[0, 5, 8, 13], bindings=[])
        self.selection = dict(dispatch_rows_pruned=False, selected_dispatch_sites={},
                              selected_methods={'31': dict(source_sha256='a' * 64, code_sha256=digest, class_id=12)})
        self.calls = []
        self.symbols = {'boom_m31_body': 4096}
        for pc, op, cp in [(0, 185, 7), (5, 182, 2), (8, 185, 7)]:
            label = f'boom_batch_call_12_{cp}_{op}'
            site = dict(label=label, opcode=op, constant=cp, caller_class=12, descriptor='()V',
                        resolved_method=100+cp, dispatch={'interface': op == 185})
            self.method['bindings'].append(dict(deepcopy(site), caller_method=31, kind='virtual_dispatch'))
            self.selection['selected_dispatch_sites'][label] = dict(
                site, diagnostic=None, caller_methods=[31], table=cp+5, class_sha256='a' * 64)
            self.calls.append(dict(caller=31, PC=pc, opcode=op, constant=cp,
                                   kind='interface-dispatch' if op == 185 else 'virtual-dispatch',
                                   member=dict(interface=op == 185, descriptor='()V')))
            self.symbols[label] = 8192 + 16*cp
        self.plan = self.qualify()
        self.body = bytearray()
        self.flags = 0x60000000
        for row in self.plan:
            self.body.extend(self.marker(row['PC']))
            self.emit(self.symbols[row['label']])
        self.body.extend(self.marker(13))

    def marker(self, pc):
        return b'\xc7\x84\x24' + struct.pack('<II', 280, pc)

    def emit(self, target):
        self.body.extend(b'\xe8' + struct.pack('<i', target - 4096 - len(self.body) - 5))

    def virtual_section(self, start, length):
        return {'flags': self.flags}

    def at(self, start, length):
        self.assertEqual((start, length), (4096, len(self.body)))
        return bytes(self.body)

    def qualify(self):
        return D.qualify([self.method], self.selection, self.calls)

    def verify(self):
        owner = dict(runtime_functions=[(4096, 4096 + len(self.body), 0)])
        return D.verify(self, self.symbols, owner, self.plan)

    def test_repeated_constant_distinct_calls(self):
        rows = self.verify()
        self.assertEqual([r['PC'] for r in rows], [0, 5, 8])
        self.assertEqual(rows[0]['adapter_RVA'], rows[2]['adapter_RVA'])
        self.assertNotEqual(rows[0]['call_RVA'], rows[2]['call_RVA'])

    def test_unknown_or_duplicate_position(self):
        for value in (5, 11):
            self.calls[0]['PC'] = value
            self.assertRaises(ValueError, self.qualify)

    def test_no_lost_or_duplicate_binding(self):
        edge = self.calls.pop()
        self.assertRaises(ValueError, self.qualify)
        self.calls.append(edge)
        self.method['bindings'].append(self.method['bindings'][0])
        self.assertRaises(ValueError, self.qualify)

    def test_wrong_member_or_constant_pool(self):
        for obj, name, value in [(self.calls[0], 'constant', 2), (self.calls[0]['member'], 'interface', False),
                                 (self.method['bindings'][1], 'caller_method', 99),
                                 (self.method, 'Code_hex', '00'), (self.selection, 'dispatch_rows_pruned', True)]:
            old = obj[name]
            obj[name] = value
            self.assertRaises(ValueError, self.qualify)
            obj[name] = old

    def test_call_elsewhere_cannot_satisfy_the_current_pc(self):
        self.body[12] ^= 1
        self.assertRaises(ValueError, self.verify)

    def test_readonly_code_and_trace_interval(self):
        self.flags |= 0x80000000
        self.assertRaises(ValueError, self.verify)
        self.flags = 0x60000000
        self.body[19] ^= 8
        self.assertRaises(ValueError, self.verify)

    def test_ambiguous_or_missing_frame(self):
        self.body.extend(self.marker(5))
        self.assertRaises(ValueError, self.verify)
        self.assertRaises(ValueError, D.verify, self, self.symbols, {'runtime_functions': []}, self.plan)


if __name__ == '__main__':
    unittest.main()
