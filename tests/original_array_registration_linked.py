"""Exercise static declaration order, storage identity and x64 array registration."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
import unittest


_spec = spec_from_file_location('linked', Path(__file__).resolve().parents[1] / 'scripts' /
                               'original-array-registration-linked.py')
LINK = module_from_spec(_spec)
_spec.loader.exec_module(LINK)


class StaticProperties(unittest.TestCase):
    def setUp(self):
        self.classes, self.raw, self.storage = {}, {}, {}
        self.member = dict(owner='Block', name='active', descriptor='LKey;')
        self.sources = SimpleNamespace(classes=self.classes, raw=lambda c: self.raw[c['id']],
                                       lookup=lambda loader, name: next(
                                           c for c in self.classes.values() if c['name'] == name))
        self.add(1, 'Block', 'Base', ['Properties'])
        self.add(2, 'Base', fields=True)
        self.add(3, 'Properties', interfaces=['Shared'], interface=True)
        self.add(4, 'Shared', fields=True, interface=True)

    def add(self, cid, name, parent=None, interfaces=(), *, fields=False, interface=False):
        access = 0x601 if interface else 0x21
        origin = dict(loader='app', sha256=str(cid) * 64)
        self.classes[cid] = dict(id=cid, name=name, access=access, origin=origin, superclass=parent,
                                 interfaces=list(interfaces))
        data = [dict(name='active', descriptor='LKey;', access=25)] if fields else []
        self.raw[cid] = SimpleNamespace(name=name, access=access, fields=data,
                                        parent=parent, interfaces=list(interfaces))
        self.storage[cid] = dict(class_id=cid, name=name, source_sha256=origin['sha256'], diagnostic=None,
                                 fields=[dict(f, index=i, reference=True, declared_storage_bytes=8)
                                         for i, f in enumerate(data)])

    def resolve(self):
        return LINK._storage(self.sources, self.classes[1], self.member, self.storage)

    def test_resolve_superinterface_before_superclass(self):
        self.assertEqual(self.resolve(), dict(declaration=4, index=0, path=[1, 3, 4],
                                              ensure=True, symbol='boom_s4_0'))

    def test_local_declaration_shadows_interface(self):
        self.add(1, 'Block', 'Base', ['Properties'], fields=True)
        self.assertEqual(self.resolve(), dict(declaration=1, index=0, path=[1],
                                              ensure=False, symbol='boom_s1_0'))

    def test_empty_interface_diamond_falls_through_to_base(self):
        self.add(4, 'Shared', interface=True)
        self.add(5, 'Other', interfaces=['Shared'], interface=True)
        self.add(1, 'Block', 'Base', ['Properties', 'Other'])
        self.assertEqual(self.resolve()['path'], [1, 2])

    def test_reject_interface_cycle(self):
        self.add(4, 'Shared', interfaces=['Properties'], interface=True)
        self.assertRaises(ValueError, self.resolve)

    def test_reject_instance_or_inaccessible_member(self):
        for access in (1, 10):
            self.raw[4].fields[0]['access'] = access
            self.storage[4]['fields'][0]['access'] = access
            self.assertRaises(ValueError, self.resolve)

    def test_reject_wrong_declaration_hash_or_slot(self):
        stored = self.storage[4]
        for delta in (dict(source_sha256='unknown'), dict(name='Other'), dict(diagnostic=1)):
            self.storage[4] = dict(stored, **delta)
            self.assertRaises(ValueError, self.resolve)
        for delta in (dict(index=2), dict(reference=False), dict(declared_storage_bytes=4), dict(access=9)):
            self.storage[4] = dict(stored, fields=[dict(stored['fields'][0], **delta)])
            self.assertRaises(ValueError, self.resolve)

    def fixture(self):
        declaration = dict(access=4, name='configure', descriptor='(LBuilder;)V')
        code = bytes.fromhex('2b04bd00015903b2000253b6000357b1')
        caller = self.classes[1]
        caller['method_ids'] = [7]
        raw = self.raw[1]
        raw.methods = [declaration]
        raw.code = lambda value: dict(bytes=code, handlers=[], max_stack=5, max_locals=2)
        raw.class_name = lambda index: {1: 'Key'}[index]
        builder = dict(owner='Builder', name='add', descriptor='([LKey;)LBuilder;', interface=False)
        raw.member = lambda index: {2: self.member, 3: builder}[index]
        method = dict(declaration, Class=1, UID=7, Class_SHA256=caller['origin']['sha256'], max_stack=5,
                      max_locals=2, Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(),
                      emitted_PCs=[0, 1, 2, 5, 6, 7, 10, 11, 14, 15])
        record = dict(UID=7, element='Key', constant=3, PC=11,
                      fields=[dict(index=0, PC=7, field=deepcopy(self.member))])
        call = dict(caller=7, constant=3, member=deepcopy(builder), PC=11, opcode=182, label='add')
        return method, record, call

    def test_wide_seventh_property_preserves_declaration_and_trace(self):
        method, record, call = self.fixture()
        code = bytes.fromhex('2b1007bd0001') + b''.join(bytes([89, i + 3, 178, 0, 2, 83]) for i in range(6))
        code += bytes.fromhex('591006b2000253 b6000357b1')
        pcs = [0, 1, 3] + [i + offset for i in range(6, 42, 6) for offset in (0, 1, 2, 5)]
        pcs.extend([42, 43, 45, 48, 49, 52, 53])
        self.raw[1].code = lambda value: dict(bytes=code, handlers=[], max_stack=5, max_locals=2)
        method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=pcs)
        fields = [dict(index=i, PC=pc, field=self.member) for i, pc in enumerate([8, 14, 20, 26, 32, 38, 45])]
        record.update(PC=49, fields=fields)
        call.update(PC=49)
        proof = LINK.plan(self.sources, method, record, self.storage, call)
        self.assertEqual(proof['fields'][-1], dict(self.resolve(), position=6, PC=45))
        pcs[pcs.index(43)] = 44
        self.assertRaisesRegex(ValueError, 'trace', LINK.plan, self.sources, method, record, self.storage, call)

    def test_wide_reject_truncated_operands_and_signed_constants(self):
        for body in ('10', '1100', '10ffbd0001', '118000bd0001', '04bd00015911', '04bd00015910ffb2000253'):
            self.assertRaises(ValueError, LINK._array, bytes.fromhex(body), 0)

    def test_plan_reconstructs_static_storage_from_original_constant(self):
        method, record, call = self.fixture()
        proof = LINK.plan(self.sources, method, record, self.storage, call)
        self.assertEqual(proof['fields'], [dict(self.resolve(), PC=7, position=0)])
        self.assertEqual(proof['constants'], {1: 'Key'})

    def test_reject_modified_batch_request_or_trace(self):
        for change in ('field', 'position', 'element', 'call', 'class', 'trace'):
            method, record, call = self.fixture()
            if change == 'field':
                record['fields'][0]['field']['name'] = 'inactive'
            elif change == 'position':
                record['fields'][0]['index'] = 1
            elif change == 'element':
                record['element'] = 'Other'
            elif change == 'call':
                call['member']['name'] = 'other'
            elif change == 'class':
                method['Class_SHA256'] = '0' * 64
            else:
                method['emitted_PCs'].remove(10)
            with self.subTest(change=change), self.assertRaises(ValueError):
                LINK.plan(self.sources, method, record, self.storage, call)


class LinkedProperties(unittest.TestCase):
    def test_own_static_field_load_from_rip(self):
        block = bytes.fromhex('488b05 f9000000 48898424 f0000000')
        field = dict(ensure=False, symbol='cell')
        LINK._field(block, 256, {'cell': 512}, 7, field, 1024)
        self.assertRaises(ValueError, LINK._field, block, 256, {'cell': 520}, 7, field, 1024)

    def test_cross_class_initialization_before_read(self):
        # All addresses are relative to this test method's instruction stream.
        block = bytes.fromhex('488d0d f9000000 488b542430 e8 ef010000 85c0 741a '
                              '4c8b542430 41c74204 07000000 41c74208 08000000 e9 d1020000 '
                              '488b05 ca030000 48898424 f0000000')
        field = dict(ensure=True, symbol='cell', declaration=3, PC=7)
        symbols = dict(boom_class3=256, boom_class_ensure32=512, cell=1024)
        LINK._field(block, 0, symbols, 8, field, 768)
        for i in (3, 13, 20, 29, 36, 43, 50, 57):
            changed = bytearray(block)
            changed[i] ^= 1
            with self.subTest(offset=i), self.assertRaises(ValueError):
                LINK._field(bytes(changed), 0, symbols, 8, field, 768)

    @staticmethod
    def builder():
        block = bytes.fromhex('4c8b542430 41c74204 0b000000 41c74208 07000000 4883bc24 d0000000 00 751e '
                              '4c8b542430 41c702 04000000 41c74204 0b000000 41c74208 07000000 eb5d '
                              '488b8424 d0000000 4889442440 488b8424 d8000000 4889442448 '
                              '488b4c2430 488d542440 e8 99000000 4c8b542430 41833a00 7529 49837a1000 7522 48898424 d0000000')
        request = dict(PC=11, label='add')
        call = dict(caller=7, PC=11, label='add', call_RVA=98, adapter_RVA=256)
        return block, request, call

    def test_builder_rejects_swapped_arguments_or_different_branch(self):
        block, request, call = self.builder()
        LINK._builder(block, 0, 7, request, call, 155)
        for offset in (30, 61, 66, 79, 99, 113, 117, 120):
            changed = bytearray(block)
            changed[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                LINK._builder(bytes(changed), 0, 7, request, call, 155)

    def test_builder_requires_both_error_kind_and_pending_throwable(self):
        block, request, call = self.builder()
        for lo, hi in ((108, 114), (114, 121)):
            with self.subTest(offset=lo):
                self.assertRaises(ValueError, LINK._builder, block[:lo] + block[hi:], 0, 7, request, call, 155)

    def test_builder_rejects_old_single_guard_even_when_offsets_match(self):
        block, request, call = self.builder()
        old = bytearray(block[:114] + block[121:])
        old[61], old[113] = 0x56, 0x22
        self.assertRaises(ValueError, LINK._builder, old, 0, 7, request, call, 148)


if __name__ == '__main__':
    unittest.main()
