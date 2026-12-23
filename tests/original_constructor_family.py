"""Original constructor families and Win64 reflective dispatch records."""
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


def module(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


F = module('original-constructor-family')
L = module('original-constructor-family-linked')


class Declaration:
    def __init__(self, cid, name, parent, descriptor='()V', loader='vanilla-application'):
        self.name, self.parent, self.access = name, parent, 0x21
        self.methods = [dict(name='<init>', descriptor=descriptor, access=1)]
        self.body = bytes.fromhex('2a 09 b70001 b1') if parent else b'\xb1'
        self.handlers = []
        self.cls = dict(id=cid, name=name, access=self.access, method_ids=[100 + cid],
                        origin=dict(sha256=f'class{cid}', loader=loader))

    def code(self, method):
        return dict(bytes=self.body, handlers=self.handlers)

    def member(self, index):
        return dict(owner=self.parent, name='<init>', descriptor='(J)V', interface=False)


class Family(unittest.TestCase):
    def setUp(self):
        self.raws = [
            Declaration(0, 'lib/Value', None, '(J)V'),
            Declaration(1, 'app/Word', 'lib/Value'),
            Declaration(2, 'app/Size', 'lib/Value'),
            Declaration(3, 'other/Short', 'lib/Value'),
            Declaration(4, 'app/Other', 'lib/Value', loader='platform'),
            Declaration(5, 'app/Skipped', 'lib/Value'),
        ]
        self.classes = [r.cls for r in self.raws]
        self.selection = dict(selected_classes=[], selected_methods={})
        self.pending = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, rows=[])
        for cid, raw in enumerate(self.raws):
            item, _, _ = F.B._method(self, raw.cls, 0, {})
            if cid != 5:
                self.selection['selected_classes'].append(dict(class_id=cid, source_sha256=item['origin']['sha256']))
            if cid == 0:
                self.selection['selected_methods']['100'] = dict(
                    class_id=0, name='<init>', descriptor='(J)V', code_sha256=item['Code_SHA256'],
                    source_sha256=item['origin']['sha256'])
                continue
            self.pending['rows'].append(dict(Class=cid, slot=0, UID=item['UID'], symbol=f'boom_m{item["UID"]}',
                                             descriptor='()V', Java_implementation_supplied=False,
                                             original_Class_SHA256=item['origin']['sha256'],
                                             original_Code_SHA256=item['Code_SHA256']))
            if cid == 1:
                self.observed = dict(verified=True, execution_inferred=False, observed_constructor=item,
                                     constructor_writes=[dict(UID=101, pid=3), dict(UID=101, pid=4)])

    def lookup(self, loader, name):
        return next((r for r in self.classes if r['name'] == name and r['origin']['loader'] == loader), None)

    def raw(self, cls):
        return self.raws[cls['id']]

    def discover(self, limit=64):
        return F.discover(self, self.selection, self.pending, self.observed, max_methods=limit)

    def test_compatible_peers_only(self):
        plan = self.discover()
        self.assertEqual(plan['family_root_uids'], [101, 102])
        self.assertEqual([c['target'] for c in plan['calls']], [100, 100])
        self.assertFalse(plan['execution_inferred'])
        self.assertEqual(self.discover(1)['family_root_uids'], [101])

    def test_skip_control_flow_and_handlers(self):
        self.raws[2].handlers = [dict(start=0)]
        self.assertEqual(self.discover()['family_root_uids'], [101])
        self.raws[2].handlers = []
        self.raws[2].body = bytes.fromhex('a70003 2a 09 b70001 b1')
        self.pending['rows'][1]['original_Code_SHA256'] = hashlib.sha256(self.raws[2].body).hexdigest()
        self.assertEqual(self.discover()['family_root_uids'], [101])

    def test_reject_changed_code_or_missing_observed_root(self):
        self.pending['rows'][0]['original_Code_SHA256'] = 'changed'
        with self.assertRaises(ValueError):
            self.discover()
        self.pending['rows'].pop(0)
        with self.assertRaises(ValueError):
            self.discover()

    def test_cycle_does_not_loop(self):
        self.raws[2].parent = self.raws[2].name
        with self.assertRaises(ValueError):
            self.discover()


class Image:
    base = 0x140000000

    def __init__(self):
        self.data = bytearray(512)
        self.frames = [(360, 400, 0)]
        struct.pack_into('<Bi', self.data, 320, 0xe9, 360 - 325)
        struct.pack_into('<2Q', self.data, 32, self.base + 64, 0)
        struct.pack_into('<6I4Q2I', self.data, 64, 0x564e4943, 1, 3, 1, 0, 0, self.base + 216,
                         self.base + 224, self.base + 320, self.base + 128, 7, 0)
        struct.pack_into('<2IQ', self.data, 128, 8, 9, self.base + 256)

    def at(self, pos, size):
        return self.data[pos:pos + size]

    def virtual_section(self, pos, size):
        return dict(flags=0x60000000 if pos >= 320 else 0x40000000)


class LinkedConstructors(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.symbols = {L.TABLE: 32, 'boom_layout3': 216, 'boom_class3': 224, 'boom_t9': 256,
                        'boom_m7': 320, 'boom_m7_body': 360}
        self.record = dict(method=7, owner=3, descriptor='(LT;)V', parameters=[dict(kind=8, type_id=9)],
                           noninstantiable=False, target_emitted=True, available=True,
                           source_sha256='class', code_sha256='code')
        self.delta = dict(verified=True, all_old_Java_and_initialization_PROCs_preserved=True,
                          added_ready_indices=[0], pending_method_UIDs=[])
        self.selected = {'7': dict(class_id=3, name='<init>', descriptor='(LT;)V',
                                   source_sha256='class', code_sha256='code')}

    def verify(self):
        plan = L.plan(dict(records=[self.record]), self.delta, self.selected, [7])
        return L.verify(self.image, self.symbols, plan)

    def test_exact_reflective_route(self):
        self.assertEqual(self.verify(), [dict(UID=7, slot_RVA=32, record_RVA=64, size=80, entry_RVA=320)])

    def test_short_constructor_jump(self):
        self.image.data[320:322] = bytes((0xeb, 360 - 322))
        self.assertEqual(self.verify()[0]['entry_RVA'], 320)

    def test_pending_stub_or_wrong_body(self):
        for op, arg in ((0xba, 7), (0xe9, 361 - 325)):
            struct.pack_into('<Bi', self.image.data, 320, op, arg)
            with self.subTest(op=op), self.assertRaises(ValueError):
                self.verify()

    def test_body_requires_unwind_entry(self):
        self.image.frames = [(359, 400, 0)]
        with self.assertRaises(ValueError):
            self.verify()

    def test_writable_constructor_entry_rejected(self):
        self.image.virtual_section = lambda pos, size: dict(
            flags=0xe0000000 if pos == 320 else 0x60000000 if pos >= 320 else 0x40000000)
        with self.assertRaises(ValueError):
            self.verify()

    def test_read_only_corruption_checks(self):
        for pos in (32, 40, 64, 72, 88, 96, 104, 112, 120, 128, 136):
            self.image.data[pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                self.verify()
            self.image.data[pos] ^= 1

    def test_pending_or_changed_code_rejected(self):
        self.delta['pending_method_UIDs'] = [7]
        with self.assertRaises(ValueError):
            self.verify()
        self.delta['pending_method_UIDs'] = []
        self.selected['7']['code_sha256'] = 'other'
        with self.assertRaises(ValueError):
            self.verify()

    def replay(self):
        source = hashlib.sha256(b'class').hexdigest()
        code = hashlib.sha256(b'\x2a\xb7\x00\x01\xb1').hexdigest()
        asm = hashlib.sha256(b'assembly').hexdigest()
        self.record.update(slot=2, modifiers=1, target_emitted=False, source_sha256=source, code_sha256=code)
        self.selected['7'].update(source_sha256=source, code_sha256=code)
        method = dict(UID=7, Class=3, declared_slot=2, access=1, name='<init>', descriptor='(LT;)V',
                      Class_SHA256=source, Code_hex='2ab70001b1', Code_SHA256=code, assembly_SHA256=asm)
        unit = dict(UID=7, complete_COFF_equal=True, exports=['boom_m7', 'boom_m7_body'],
                    assembly=dict(digest=dict(sha256=asm)), canonical_assembly=dict(digest=dict(sha256=asm)),
                    object=dict(path='actual.obj'), canonical_object=dict(path='reference.obj'))
        return method, unit

    def projected(self, *pairs):
        return L.plan(dict(records=[self.record]), self.delta, self.selected, [7], replayed=pairs)

    def test_replay_requires_real_entry(self):
        plan = self.projected(self.replay())
        self.assertEqual(plan['replayed_methods'], [7])
        self.assertIs(self.record['target_emitted'], False)
        self.assertEqual(L.verify(self.image, self.symbols, plan)[0]['entry_RVA'], 320)
        self.image.data[320] = 0xba
        with self.assertRaises(ValueError):
            L.verify(self.image, self.symbols, plan)

    def test_replay_must_cover_exactly_unemitted_entries(self):
        method, unit = pair = self.replay()
        for pairs in ([], [pair, pair], [(dict(method, UID=8), unit)]):
            with self.subTest(pairs=pairs), self.assertRaises(ValueError):
                self.projected(*pairs)
        self.record['target_emitted'] = True
        with self.assertRaises(ValueError):
            self.projected(pair)
        self.assertNotIn('replayed_methods', self.projected())

    def test_replay_cannot_enable_unavailable_or_pending_entries(self):
        pair = self.replay()
        self.record['available'] = False
        with self.assertRaises(ValueError):
            self.projected(pair)
        self.record['available'] = True
        self.delta['pending_method_UIDs'] = [7]
        with self.assertRaises(ValueError):
            self.projected(pair)

    def test_replay_rejects_different_class_slot_or_code(self):
        method, unit = self.replay()
        for field, value in [('Class', 4), ('Class_SHA256', '0' * 64), ('declared_slot', 3),
                             ('access', 2), ('name', 'apply'), ('descriptor', '()V'),
                             ('Code_hex', 'b1'), ('Code_SHA256', '0' * 64), ('assembly_SHA256', '0' * 64)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.projected((dict(method, **{field: value}), unit))
        for flags in (0x8, 0x100, 0x400):
            self.record['modifiers'] = flags
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                self.projected((dict(method, access=flags), unit))

    def test_replay_rejects_incomplete_machine_pair(self):
        method, unit = self.replay()
        changed = dict(digest=dict(sha256='0' * 64))
        for field, value in [('UID', 8), ('complete_COFF_equal', False), ('exports', ['boom_m7']),
                             ('assembly', changed), ('canonical_assembly', changed),
                             ('canonical_object', unit['object'])]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.projected((method, dict(unit, **{field: value})))
