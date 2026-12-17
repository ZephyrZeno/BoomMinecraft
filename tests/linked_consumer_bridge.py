"""Independent x64 bridge fixture and corruption tests for a static Consumer."""
from pathlib import Path
from struct import pack, pack_into
import importlib.util
import unittest


spec = importlib.util.spec_from_file_location(
    'consumer_bridge', Path(__file__).resolve().parents[1] / 'scripts' / 'linked-consumer-bridge.py')
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


class Frame:
    def __init__(self):
        self.flags = 0x60000020
        self.start = 0x1200
        self.symbols = dict(boom_m42_body=self.start, boom_heap_ptr=0x8000,
                            boom_heap_contains=0x1100, boom_runtime_type_map=0x4000, boom_t8=0x4200,
                            boom_runtime_cast=0x2100, boom_class4=0x6000, boom_class_ensure32=0x2200,
                            boom_m13=0x900)
        self.bindings = {'test/Owner': 4, '[F': 8}
        contract = dict(instantiated_arguments=['[F'], implementation_arguments=['[F'], captures=[],
                        instantiated_descriptor='([F)V', implementation=dict(reference_kind=6),
                        interface=dict(name='java/util/function/Consumer'),
                        implementation_member=dict(method=13, owner='test/Owner', class_id=4, descriptor='([F)V'))
        self.record = dict(contract=contract, type_id=20, methods=[{}, {}, dict(
            id=42, class_id=20, name='accept', descriptor='(Ljava/lang/Object;)V', code_length=9)])
        self.code = bytearray(b'\x90')
        self.failures = []

        def put(data):
            self.code.extend(bytes.fromhex(data))

        def ref(opcode, label):
            at = self.start + len(self.code)
            put(opcode)
            self.code.extend(pack('<i', self.symbols[label] - self.start - len(self.code) - 4))
            return at

        def pc(n):
            put('c7842418010000')
            self.code.extend(pack('<I', n))
            put('c74304')
            self.code.extend(pack('<I', n))
            put('c743082a000000')

        def status(near):
            for check in ('833b00', '48837b1000', '833b00'):
                put(check)
                put('0f85' if near else '75')
                self.failures.append((len(self.code), 4 if near else 1))
                self.code.extend(bytes(4 if near else 1))

        pc(2)
        put('498b442408 4889842448010000 4885c0')
        self.null_jump = len(self.code)
        put('7417')
        ref('488b0d', 'boom_heap_ptr')
        put('488bd0')
        ref('e8', 'boom_heap_contains')
        put('85c0 0f84')
        bad = len(self.code)
        put('00000000 488b8c2448010000')
        ref('488d15', 'boom_runtime_type_map')
        ref('4c8d05', 'boom_t8')
        put('4c8bcb')
        ref('e8', 'boom_runtime_cast')
        status(True)
        self.store = len(self.code)
        put('4889442440')
        pc(5)
        ref('488d0d', 'boom_class4')
        put('488bd3')
        ref('e8', 'boom_class_ensure32')
        status(False)
        put('488bcb 488d542440')
        target = ref('e8', 'boom_m13')
        self.factory = dict(edges=[dict(caller=42, callee=13, call_RVA=target, target_RVA=0x900)])
        status(False)
        pc(8)
        self.finish = len(self.code)
        put('eb1a')
        pack_into('<i', self.code, bad, len(self.code) - bad - 4)
        put('c70307000000 eb06 c70304000000')
        for site, size in self.failures:
            pack_into('<b' if size == 1 else '<i', self.code, site, len(self.code) - site - size)
        put('48c784244001000000000000 c78424e000000000000000')
        self.frames = [(self.start, self.start + len(self.code), 0x5000)]

    def at(self, rva, size):
        return bytes(self.code[rva - self.start:rva - self.start + size])

    def virtual_section(self, start, size):
        return {'flags': self.flags}

    def verify(self):
        return bridge.verify(self, self.symbols, self.record, self.bindings, self.factory)


class LinkedConsumer(unittest.TestCase):
    def test_cast_precedes_initialization_and_call(self):
        proof = Frame().verify()
        self.assertEqual(proof['failure_branches'], 9)
        self.assertLess(proof['cast_RVA'], proof['ensure_RVA'])
        self.assertLess(proof['ensure_RVA'], proof['call_RVA'])
        self.assertFalse(proof['execution_inferred'])

    def test_all_external_targets(self):
        for symbol in Frame().symbols.keys() - {'boom_m42_body'}:
            f = Frame()
            f.symbols[symbol] += 1
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                f.verify()

    def test_all_exception_edges(self):
        for site, _ in Frame().failures:
            f = Frame()
            f.code[site] ^= 1
            with self.subTest(site=site), self.assertRaises(ValueError):
                f.verify()

    def test_argument_and_return_path(self):
        for name, offset in [('null_jump', 1), ('store', 4), ('finish', 1), ('finish', -1)]:
            f = Frame()
            f.code[getattr(f, name) + offset] ^= 1
            with self.subTest(instruction=name, offset=offset), self.assertRaises(ValueError):
                f.verify()

    def test_wrong_array(self):
        f = Frame()
        f.bindings = {'test/Owner': 4, '[D': 8}
        with self.assertRaises(ValueError):
            f.verify()

    def test_wrong_factory_edge(self):
        f = Frame()
        f.factory['edges'][0]['call_RVA'] += 1
        with self.assertRaises(ValueError):
            f.verify()

    def test_wrong_frame_or_permissions(self):
        for variant in ('duplicate', 'short', 'writable'):
            f = Frame()
            if variant == 'duplicate':
                f.frames *= 2
            elif variant == 'short':
                f.frames = [(f.start, f.start + 2, 0x5100)]
            else:
                f.flags |= 0x80000000
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                f.verify()


if __name__ == '__main__':
    unittest.main()
