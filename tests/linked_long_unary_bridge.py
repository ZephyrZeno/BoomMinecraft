"""x64 calling convention and cleanup checks for an exact static (J)J target."""
from struct import pack, pack_into
import unittest

from linked_consumer_bridge import Frame, bridge
from original_long_unary import batch


class UnaryFrame(Frame):
    def __init__(self, *, handler=False):
        self.start, self.flags = 0x1800, 0x60000020
        self.record = batch()[0][0]
        self.record['methods'][2]['code_length'] = 6
        self.bindings = {'example/Host': 4}
        self.symbols = dict(boom_m42_body=self.start, boom_m13=0x900, boom_class4=0x7000,
                            boom_class_ensure32=0x1000, boom_trace_pool=0x7100, boom_trace_leave=0x2000)
        self.code = bytearray()
        self.offsets = {}

        def emit(text, label=None):
            if label:
                self.offsets[label] = len(self.code)
            self.code.extend(bytes.fromhex(text))

        def pc(n):
            emit('c7842418010000', 'pc' + str(n))
            self.code.extend(pack('<I', n))
            emit('c74304')
            self.code.extend(pack('<I', n))
            emit('c743082a000000')

        def ref(op, name):
            at = self.start + len(self.code)
            emit(op)
            self.code.extend(pack('<i', self.symbols[name] - self.start - len(self.code) - 4))
            return at

        branches = []

        def status():
            for check in ('833b00', '48837b1000', '833b00'):
                emit(check + '75')
                branches.append(len(self.code))
                emit('00')

        if not handler:
            pc(0)
        emit('498b442408', 'input')
        emit('4889442440', 'argv')
        if handler:
            emit('498b442410', 'throwable')
            emit('4889442448', 'argv2')
        pc(4 if handler else 2)
        ref('488d0d', 'boom_class4')
        emit('488bd3')
        ref('e8', 'boom_class_ensure32')
        status()
        emit('488bcb 488d542440')
        call = ref('e8', 'boom_m13')
        self.factory = dict(edges=[dict(caller=42, callee=13, call_RVA=call, target_RVA=0x900)])
        status()
        if not handler:
            emit('4889842440010000', 'save')
        pc(7 if handler else 5)
        emit('eb1a c70307000000 eb06 c70304000000', 'done')
        for site in branches:
            pack_into('<b', self.code, site, len(self.code) - site - 1)
        self.branches = branches
        emit('48c784244001000000000000 c78424e000000000000000')
        emit('833b007507 48837b1000743a c78424e000000001000000', 'status')
        emit('4c8b13 4c899424c0000000 4c8b5308 4c899424c8000000', 'context_save')
        emit('4c8b5310 4c899424d0000000 4c8b5318 4c899424d8000000')
        ref('488d0d', 'boom_trace_pool')
        emit('488d942400010000 4c8bc3')
        ref('e8', 'boom_trace_leave')
        emit('83bc24e000000000742f', 'skip')
        emit('4c8b9424c0000000 4c8913 4c8b9424c8000000 4c895308', 'context_restore')
        emit('4c8b9424d0000000 4c895310 4c8b9424d8000000 4c895318')
        emit('ff4b0c 833b007507 48837b10007422', 'depth')
        emit('48c784244001000000000000 eb14', 'clear')
        emit('c7030a000000 c7430400000000 c743082a000000')
        emit('488b842440010000 4881c460010000 415f415e415d415c5f5e5bc3', 'restore')
        self.frames = [(self.start, self.start + len(self.code), 0x5000)]

    def verify(self):
        return bridge.verify_long_unary(self, self.symbols, self.record, self.bindings, self.factory)


class LinkedUnary(unittest.TestCase):
    def test_full_width_and_return(self):
        proof = UnaryFrame().verify()
        self.assertEqual((proof['value_bits'], proof['argv_offset'], proof['failure_branches']), (64, 8, 6))
        self.assertLess(proof['ensure_RVA'], proof['call_RVA'])
        self.assertLess(proof['call_RVA'], proof['leave_RVA'])
        self.assertFalse(proof['execution_inferred'])

    def test_reject_dword_and_wrong_slot(self):
        for name, pos in [('input', 0), ('input', 4), ('argv', 4), ('save', 0), ('save', 4),
                          ('restore', 0), ('restore', 4)]:
            f = UnaryFrame()
            f.code[f.offsets[name] + pos] ^= 8
            with self.subTest(name=name, pos=pos), self.assertRaises(ValueError):
                f.verify()

    def test_failure_destinations(self):
        for offset in UnaryFrame().branches:
            f = UnaryFrame()
            f.code[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                f.verify()

    def test_context_and_trace(self):
        for name in ('pc0', 'pc2', 'pc5', 'done', 'status', 'context_save', 'skip',
                     'context_restore', 'depth', 'clear'):
            f = UnaryFrame()
            f.code[f.offsets[name] + 1] ^= 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                f.verify()

    def test_linked_targets(self):
        for name in UnaryFrame().symbols.keys() - {'boom_m42_body'}:
            f = UnaryFrame()
            f.symbols[name] += 1
            with self.subTest(name=name), self.assertRaises(ValueError):
                f.verify()
        f = UnaryFrame()
        f.factory['edges'][0]['call_RVA'] += 2
        with self.assertRaises(ValueError):
            f.verify()

    def test_signature_and_frame(self):
        for name in ('sam_result', 'instantiated_result', 'implementation_result'):
            f = UnaryFrame()
            f.record['contract'][name] = 'I'
            with self.subTest(name=name), self.assertRaises(ValueError):
                f.verify()
        f = UnaryFrame()
        f.flags |= 0x80000000
        with self.assertRaises(ValueError):
            f.verify()
        f = UnaryFrame()
        f.frames *= 2
        with self.assertRaises(ValueError):
            f.verify()


if __name__ == '__main__':
    unittest.main()
