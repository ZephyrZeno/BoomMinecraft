"""Negative and positive checks for linked Win64 setter instructions."""
from importlib.util import module_from_spec, spec_from_file_location
from hashlib import sha256
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest


spec = spec_from_file_location('setter_link', Path(__file__).resolve().parents[1]
                               / 'scripts/original-fluent-setters-linked.py')
V = module_from_spec(spec)
spec.loader.exec_module(V)


def rel32(destination, after):
    return struct.pack('<i', destination - after)


class SetterReceivers(unittest.TestCase):
    def setUp(self):
        self.method = dict(Class=0, UID=5)
        field = dict(name='enabled', descriptor='Z', access=2)
        self.site = dict(caller=5, opcode=181, field=dict(owner='Base', name='enabled', descriptor='Z'),
                         index=0, offset=24, storage_bytes=1, reference=False)
        self.rows = [dict(receiver_class=0, offset=24), dict(receiver_class=1, offset=40)]
        self.receivers = [0, 1]
        self.layouts = {}
        self.sources = SimpleNamespace(classes=[], raw=lambda cls: cls['raw'])
        for cid, (name, offset) in enumerate([('Base', 24), ('Child', 40)]):
            origin = dict(loader='app', sha256=str(cid) * 64)
            raw = SimpleNamespace(name=name, fields=[] if cid else [field])
            self.sources.classes.append(dict(id=cid, name=name, origin=origin, raw=raw))
            slot = dict(member=dict(field, owner=0, index=0), storage_bytes=1, reference=False, offset=offset)
            data = {'class': cid, 'fields': [slot], 'reference_prefix': 2, 'payload_bytes': offset + 1}
            self.layouts[cid] = dict(candidate=data, class_id=cid, defining_loader='app', name=name,
                                     source_sha256=origin['sha256'], diagnostic=False)

    def bind(self):
        return V.bind_receivers(self.method, self.site, self.rows, self.receivers, self.sources, self.layouts)

    def void_case(self):
        owner = self.sources.classes[0]
        owner['method_ids'] = [5]
        self.sources.lookup = lambda loader, name: owner
        raw = owner['raw']
        raw.methods = [dict(name='set', descriptor='(Z)V', access=1)]
        body = bytes.fromhex('2a1bb50001b1')
        raw.code = lambda decl: dict(bytes=body, handlers=[], max_stack=2, max_locals=2)
        raw.member = lambda index: self.site['field']
        self.method.update(raw.methods[0], Class_SHA256=owner['origin']['sha256'], declared_slot=0,
                           max_stack=2, max_locals=2, original_handlers=[], emitted_PCs=[0, 1, 2, 5],
                           Code_hex=body.hex(), Code_SHA256=sha256(body).hexdigest())
        record = dict(id=6, declaring_class=0, declaring_field=0, storage_bytes=1,
                      reference=False, rows=self.rows)
        return lambda: V.project_void(self.sources, self.method, self.layouts, [record], [1])

    def test_void_project_inherited_offset(self):
        plan = self.void_case()()
        self.assertEqual(plan['fields'][0]['rows'], self.rows)
        self.assertEqual(plan['fields'][0]['label'], 'boom_field_map6')
        self.assertEqual(plan['writes'][0]['value_opcode'], 27)

    def test_void_replay_validates_original_code(self):
        project = self.void_case()
        for change in (dict(UID=9), dict(Code_SHA256='1' * 64), dict(descriptor='(I)V'),
                       dict(max_locals=3), dict(emitted_PCs=[0, 1, 2, 4])):
            original = self.method.copy()
            self.method.update(change)
            with self.assertRaises(ValueError):
                project()
            self.method = original

    def test_void_rejects_missing_dispatch_receiver(self):
        project = self.void_case()
        self.rows.pop()
        with self.assertRaises(ValueError):
            project()

    def test_void_rejects_transformed_receiver(self):
        project = self.void_case()
        self.sources.classes[1]['origin']['transformed'] = True
        with self.assertRaises(ValueError):
            project()

    def test_distinct_offsets(self):
        self.assertEqual(self.bind(), dict(self.site, rows=self.rows))
        self.assertNotIn('rows', self.site)

    def test_parent_offset_in_subclass(self):
        self.rows[1]['offset'] = 24
        with self.assertRaises(ValueError):
            self.bind()

    def test_missing_subclass(self):
        self.rows.pop()
        with self.assertRaises(ValueError):
            self.bind()

    def test_repeated_receiver(self):
        self.rows.append(self.rows[1].copy())
        with self.assertRaises(ValueError):
            self.bind()

    def test_wrong_inherited_field(self):
        self.layouts[1]['candidate']['fields'][0]['member']['name'] = 'other'
        with self.assertRaises(ValueError):
            self.bind()

    def test_different_source(self):
        self.layouts[1]['source_sha256'] = 'c' * 64
        with self.assertRaises(ValueError):
            self.bind()

    def test_overlap_with_references(self):
        self.layouts[1]['candidate']['reference_prefix'] = 6
        self.layouts[1]['candidate']['payload_bytes'] = 48
        with self.assertRaises(ValueError):
            self.bind()

    def test_wrong_field_width(self):
        self.layouts[1]['candidate']['fields'][0]['storage_bytes'] = 4
        with self.assertRaises(ValueError):
            self.bind()


class LinkedSetters(unittest.TestCase):
    def test_void_return_jumps_over_exception(self):
        trace = bytes.fromhex('c78424 f8000000 05000000')
        save = bytes.fromhex('48898424 10010000')
        for branch in ('33c0 eb0c', '33c0 e90c000000'):
            start = trace + bytes.fromhex(branch)
            V._void_return(start + bytes(12) + save, 0, len(start))

    def test_void_rejects_wrong_exit(self):
        trace = bytes.fromhex('c78424 f8000000 05000000')
        save = bytes.fromhex('48898424 10010000')
        for branch in ('33c0 eb0b', '33c0 e90d000000', '33c9 eb0c', 'eb0c', '33c0 90 eb0c'):
            start = trace + bytes.fromhex(branch)
            with self.assertRaises(ValueError):
                V._void_return(start + bytes(12) + save, 0, len(start))
        start = trace + bytes.fromhex('33c0 eb0c')
        with self.assertRaises(ValueError):
            V._void_return(start + bytes(12) + save[:4], 0, len(start))

    def setUp(self):
        self.site = dict(field=dict(descriptor='Z'), storage_bytes=1, reference=False, PC=2)
        self.start = bytes.fromhex('488b8c24c8000000 488b542430 e801000000 4c8b542430 41833a00 7412'
                                   ' 41c7420402000000 41c742080b000000 eb41 4c8bd8 488b8424d0000000')
        self.boolean = bytes.fromhex('83e001 418803')
        self.save = bytes.fromhex('48898424d0000000')

    def check(self, body, site=None):
        return V._store(body, 11, site or self.site, 200, 208, 112)

    def test_near_exception_jump(self):
        before, after = self.start.split(bytes.fromhex('eb41'))
        before = before.replace(bytes.fromhex('7412'), bytes.fromhex('7415'))
        body = before + bytes.fromhex('e9') + rel32(112, len(before) + 5) + after + self.boolean
        self.assertEqual(self.check(body), 13)
        with self.assertRaises(ValueError):
            self.check(body.replace(bytes.fromhex('e93e000000'), bytes.fromhex('e9feffffff')))

    def test_mask_and_width(self):
        self.assertEqual(self.check(self.start + self.boolean), 13)
        for bad in ('418803', '83e002418803', '83e001418903', '83e001498903'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.check(self.start + bytes.fromhex(bad))

    def test_float_is_not_a_reference(self):
        site = dict(self.site, field=dict(descriptor='F'), storage_bytes=4)
        self.assertEqual(self.check(self.start + bytes.fromhex('418903'), site), 13)
        with self.assertRaises(ValueError):
            self.check(self.start + bytes.fromhex('498903'), site)

    def test_reference_width(self):
        site = dict(self.site, field=dict(descriptor='Lp/Tag;'), storage_bytes=8, reference=True)
        self.assertEqual(self.check(self.start + bytes.fromhex('498903'), site), 13)
        with self.assertRaises(ValueError):
            self.check(self.start + bytes.fromhex('498903'), dict(site, reference=False))

    def test_writes_are_position_specific(self):
        body = self.start + self.boolean
        for index in (4, 9, 13, 19, 27, 28, 33, 41, 46, 53):
            corrupt = bytearray(body)
            corrupt[index] ^= 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.check(corrupt)

    def test_boolean_constant(self):
        block = bytes.fromhex('48c7c001000000') + self.save
        V._value(block, 0, {}, dict(value_opcode=4), 208)
        with self.assertRaises(ValueError):
            V._value(block, 0, {}, dict(value_opcode=3), 208)

    def test_boolean_argument(self):
        source = dict(value_opcode=27, field=dict(descriptor='Z'))
        block = bytes.fromhex('488b8424c8000000') + self.save
        V._value(block, 0, {}, source, 208)
        with self.assertRaises(ValueError):
            V._value(bytes.fromhex('488b8424c0000000') + self.save, 0, {}, source, 208)
        with self.assertRaises(ValueError):
            V._value(block, 0, {}, dict(source, field=dict(descriptor='F')), 208)

    def test_argument_slot(self):
        for op in (35, 43):
            V._value(bytes.fromhex('488b8424c8000000') + self.save, 0, {}, dict(value_opcode=op), 208)
            with self.assertRaises(ValueError):
                V._value(bytes.fromhex('488b8424c0000000') + self.save, 0, {}, dict(value_opcode=op), 208)

    def test_converted_int_store(self):
        field = dict(descriptor='I')
        V._value(bytes.fromhex('488b8424c8000000') + self.save, 0, {}, dict(value_opcode=27, field=field), 208)
        site = dict(self.site, field=field, storage_bytes=4)
        self.assertEqual(self.check(self.start + bytes.fromhex('418903'), site), 13)
        with self.assertRaises(ValueError):
            self.check(self.start + self.boolean, site)

    def conversion(self, short=False):
        pc, target, throw = 400, 890, 512
        body = bytes.fromhex('488B8424D8000000 4889442440 488B4C2430 488D542440 E8') + rel32(target, pc + 28)
        for status in ('4C8B54243041833A00', '49837A1000'):
            body += bytes.fromhex(status)
            if short:
                body += bytes((0x75, throw - (pc + len(body) + 2)))
            else:
                body += bytes.fromhex('0F85') + rel32(throw, pc + len(body) + 6)
        return body + bytes.fromhex('48898424D8000000')

    def test_converted_result_survives_both_status_checks(self):
        for short in (False, True):
            self.assertEqual(V._conversion(self.conversion(short), 400, 890, 216, 512), 423)

    def test_converted_target_or_stack_slot(self):
        for target, slot in [(889, 216), (890, 208)]:
            self.assertRaises(ValueError, V._conversion, self.conversion(), 400, target, slot, 512)

    def test_converted_wrong_exception_branches(self):
        for index in (37, 39, 48, 50):
            bad = bytearray(self.conversion())
            bad[index] ^= 1
            with self.subTest(index=index):
                self.assertRaises(ValueError, V._conversion, bytes(bad), 400, 890, 216, 512)

    def test_converted_truncated_call(self):
        for size in (24, 38, 40, 49, 51, 61):
            self.assertRaises(ValueError, V._conversion, self.conversion()[:size], 400, 890, 216, 512)

    def test_static_reference_keeps_class_initialization(self):
        pc = 512
        symbols = dict(owner=1320, boom_class_ensure32=256, field=1512)
        source = dict(value_opcode=178, static_class='owner', static_field='field')
        block = (bytes.fromhex('488d0d') + rel32(1320, pc + 7)
                 + bytes.fromhex('488b542430e8') + rel32(256, pc + 17)
                 + bytes.fromhex('85c07402eb10 488b05') + rel32(1512, pc + 30) + self.save)
        V._value(block, pc, symbols, source, 208)
        for key in symbols:
            wrong = dict(symbols)
            wrong[key] += 4
            with self.subTest(key=key), self.assertRaises(ValueError):
                V._value(block, pc, wrong, source, 208)
