"""Exercise the x64 field dispatcher and both paths through the native entry."""
import struct
import unittest

from lookup_field_flow_linked import load


FIELD = load('lookup-field-native-linked')


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(4096)
        self.writable = False

    def virtual_section(self, address, size):
        if address < 1024:
            return dict(flags=0x20000000)
        return dict(flags=0x80000000 if self.writable else 0)

    def at(self, address, size):
        return self.data[address:address + size]


class NativeGetter(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.proof = dict(verified=True, method_bindings=[dict(
            member=FIELD.MEMBER.copy(), holder=51, method_uid=83, PCs=[22], opcode=182,
            access=0x101, native_provider_required=True, Java_body_required=False,
            complete_receiver_domain_is_final_holder=True, Code_bytes=None, code_sha256=None)])
        name = 'boom_derived_virtual_51_83'
        self.symbols = {name: 128, FIELD.TABLE: 1100, FIELD.INVOKE: 820, FIELD.INITIALIZE: 804,
                        'boom_t51': 1280, 'boom_class51': 1480, 'boom_m83': 320,
                        'boom_m83_native': 440, FIELD.POOL: 2024, FIELD.HANDLER: 700}
        self.calls, self.slots = [], []
        data, base = self.image.data, self.image.base
        for index, at in enumerate([200, 208]):
            self.slots.append(dict(methods=[dict(id=index)]))
            self.calls.append(dict(PC=22, caller=index, label=name, call_RVA=at))
            struct.pack_into('<Bi', data, at, 0xe8, 128-at-5)
        struct.pack_into('<3si3siBi', data, 128, b'\x4c\x8d\x05', 1100-135,
                         b'\x4c\x8d\x0d', 1240-142, 0xe9, 820-147)
        struct.pack_into('<QQ', data, 1240, base+1280, base+1280)
        struct.pack_into('<4I2Q2I', data, 1100, 0x56445350, 1, 1, 0, base+1200, 0, 13, 0)
        struct.pack_into('<IIQ', data, 1200, 51, 0, base+320)
        data[320:392] = bytes.fromhex(
            '4883ec3848894c242048895424284885c9742e8339007529488d0d00000000'
            '488b542420e80000000085c07514488b4c2420488b542428e8000000004883c438c333c04883c438c3')
        data[440:458] = bytes.fromhex('4c8d050000000041b909000000e900000000')
        for end, target in [(351, 1480), (361, 804), (380, 440), (447, 2024), (458, 700)]:
            struct.pack_into('<i', data, end-4, target-end)

    def verify(self):
        return FIELD.verify(self.image, self.symbols, self.proof, self.calls, self.slots)

    def test_complete_route(self):
        result = self.verify()
        self.assertEqual((result['caller_count'], result['operation'], result['handler']), (2, 9, 700))
        self.assertFalse(result['execution_inferred'])

    def test_changed_code_or_relocation_fails(self):
        data = self.image.data
        for at in (201, 209, 131, 138, 143, 1108, 1116, 1200, 1204, 1208, 1240, 1248,
                   338, 347, 357, 364, 376, 385, 443, 449, 454):
            with self.subTest(at=at), self.assertRaises(ValueError):
                data[at] ^= 1
                self.verify()
            data[at] ^= 1

    def test_all_slots_must_use_the_dispatcher(self):
        self.calls.pop()
        with self.assertRaisesRegex(ValueError, 'Every getter'):
            self.verify()

    def test_cannot_substitute_nonfinal_receiver(self):
        self.proof['method_bindings'][0]['complete_receiver_domain_is_final_holder'] = False
        with self.assertRaisesRegex(ValueError, 'final holder'):
            self.verify()

    def test_writable_receiver_constraints_fail(self):
        self.image.writable = True
        with self.assertRaisesRegex(ValueError, 'permissions'):
            self.verify()
