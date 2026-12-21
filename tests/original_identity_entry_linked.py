"""Win64 identity entry, initialization and service selection checks."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location('identity_entry', Path(__file__).resolve().parents[1] / 'scripts/original-identity-entry-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class IdentityWrapper(unittest.TestCase):
    def setUp(self):
        self.start = 0x2000
        self.symbols = dict(boom_class19=0x9400, boom_class_ensure32=0x1300, boom_provider_identity_pool=0x8400,
                            boom_provider_identity_service=0x2090)
        self.body = b = bytearray.fromhex('4883ec38 48894c2420 4889542428 4885c9 742e 833900 7529 488d0d')

        def relative(address):
            b.extend(struct.pack('<i', address - self.start - len(b) - 4))

        relative(self.symbols['boom_class19'])
        b.extend(bytes.fromhex('488b542420 e8'))
        relative(self.symbols['boom_class_ensure32'])
        b.extend(bytes.fromhex('85c07514 488b4c2420 488b542428 e8'))
        relative(self.start + 72)
        b.extend(bytes.fromhex('4883c438 c3 33c0 4883c438 c3 4c8d05'))
        relative(self.symbols['boom_provider_identity_pool'])
        b.extend(bytes.fromhex('41b9 01000000 eb'))
        b.append(self.symbols['boom_provider_identity_service'] - self.start - len(b) - 1)

    def check(self):
        M._entry(self.body, self.start, self.symbols, 19)

    def test_static_identity_wrapper(self):
        self.check()

    def test_object_hash_mode_must_not_replace_static_identity(self):
        self.body[81] = 0
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_addresses(self):
        for name in self.symbols:
            with self.subTest(symbol=name), self.assertRaises(ValueError):
                symbols = dict(self.symbols)
                symbols[name] += 8
                M._entry(self.body, self.start, symbols, 19)

    def test_wrong_arguments(self):
        self.body[54] = 32
        with self.assertRaises(ValueError):
            self.check()

    def test_different_class_init_branch(self):
        self.body[43] = 0x74
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_jump_into_service_stub(self):
        self.body[56] ^= 1
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_short_frame(self):
        self.body.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_reject_substitute_provider(self):
        decl = dict(loader='bootstrap', owner='java/lang/System', source_id='jdk:java.base',
                    name='identityHashCode', descriptor='(Ljava/lang/Object;)I', access=265, operation=1)
        for key, value in [('loader', 'app'), ('source_id', 'custom'), ('owner', 'java/lang/Object'),
                           ('name', 'hashCode'), ('descriptor', '()I'), ('access', 9), ('operation', 0)]:
            with self.subTest(field=key), self.assertRaises(ValueError):
                M.verify(None, {}, dict(decl, **{key: value}))


if __name__ == '__main__':
    unittest.main()
