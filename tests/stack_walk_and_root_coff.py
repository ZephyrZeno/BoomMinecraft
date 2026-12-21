"""Check x64 frame and root registration boundaries before a candidate link."""
from struct import pack, pack_into
import unittest

from management_library import load


W = load('stack-walk-extension-coff')
R = load('assembly-root-directory-coff')


class Object:
    def __init__(self, data, code=False):
        self.data = bytearray(data)
        self.sections = {
            1: dict(id=1, name='.text$mn' if code else '.rdata', size=len(data), start=128, nrel=0,
                    flags=0x60500020 if code else 0x40500040),
            2: dict(id=2, name='.bss', size=256, start=0, nrel=0, flags=0xc0500080),
        }
        self.public = {}
        self.symbols = {}
        self.refs = []

    def label(self, name, at, sid=1, storage=2):
        row = (name, at, sid, 0, storage)
        self.symbols[len(self.symbols)] = row
        if storage == 2:
            self.public[name] = row
        return row

    def pointer(self, at, symbol):
        self.refs.append((at, 1, 8, symbol))
        self.sections[1]['nrel'] += 1

    def bytes(self, section, start, size):
        return self.data[start:start+size]

    def relocations(self, section):
        return iter(self.refs if section['id'] == 1 else [])


def metadata(model):
    data = pack('<4s3I2Q2I3Q', b'SWFM', 1, 24, model['methods'], 0, 0,
                len(model['text']), model['types'], model['epoch'], 0, 0)
    obj = Object(data + model['rows'] + model['text'])
    obj.label(W.FRAME_SYMBOL, 0)
    obj.pointer(16, obj.label('swgm_rows', 64, storage=3))
    obj.pointer(24, obj.label('swgm_utf16', 64 + len(model['rows']), storage=3))
    return obj


def service(model):
    return Object(b''.join(prefix + pack('<I', model[key]) + b'\x75\x08'
                           for prefix, key in W.GUARDS) + b'\xc3', code=True)


def pool(model):
    obj = Object(bytes(224))
    obj.label(W.POOL_SYMBOL, 0)
    pack_into('<4I', obj.data, 0, 0x53574750, 1, 1, 128)
    pack_into('<Q', obj.data, 192, model['epoch'])
    obj.pointer(144, (W.FRAME_SYMBOL, 0, 0, 0, 2))
    return obj


class WalkTests(unittest.TestCase):
    def setUp(self):
        self.before = W.domain(bytes(24), b'X\0', 3, 100)
        self.method = dict(id=1, class_id=3, frame_flags=4, member_flags=17,
                           name='m\U0001f680', descriptor='()V', code_length=9)
        row = pack('<4I4H', 3, 17, 2, 8, 3, 3, 9, 4)
        self.after = W.domain(bytes(24) + row, 'Xm\U0001f680()V'.encode('utf-16-le'), 4, 300)

    def check(self, role, left, right):
        return W.verify(left, right, role, self.before, self.after)

    def test_all_consumers_and_utf16_units(self):
        W.check_extension(self.before, self.after, [self.method])
        for role, build, refs in ((W.SERVICE, service, 0), (W.POOL, pool, 1), (W.FRAMES, metadata, 2)):
            self.assertEqual(self.check(role, build(self.before), build(self.after)), refs)

    def test_method_identity_and_text(self):
        for key in self.method:
            value = self.method[key]
            changed = dict(self.method, **{key: value + 1 if isinstance(value, int) else value + 'x'})
            self.assertRaises(ValueError, W.check_extension, self.before, self.after, [changed])

    def test_reject_stale_generation_or_changed_prefix(self):
        for update in (dict(epoch=100), dict(text=b'xx' + self.after['text'][2:]),
                       dict(rows=b'x' + self.after['rows'][1:]), dict(types=5)):
            self.assertRaises(ValueError, W.check_extension, self.before,
                              dict(self.after, **update), [self.method])

    def test_old_offset_must_not_survive_row_extension(self):
        left, right = metadata(self.before), metadata(self.after)
        right.refs[1] = left.refs[1]
        self.assertRaises(ValueError, self.check, W.FRAMES, left, right)

    def test_old_or_missing_compare(self):
        self.assertRaises(ValueError, self.check, W.SERVICE, service(self.before), service(self.before))
        left, right = service(self.before), service(self.after)
        left.data[0] = right.data[0] = 0
        self.assertRaises(ValueError, self.check, W.SERVICE, left, right)

    def test_protect_service_instruction_and_metadata(self):
        for role, build, pos in ((W.SERVICE, service, -1), (W.POOL, pool, 192),
                                 (W.FRAMES, metadata, 40), (W.FRAMES, metadata, 72),
                                 (W.FRAMES, metadata, -1)):
            left, right = build(self.before), build(self.after)
            right.data[pos] ^= 1
            self.assertRaises(ValueError, self.check, role, left, right)

    def test_reject_relocation_across_guard(self):
        left, right = service(self.before), service(self.after)
        for obj in (left, right):
            obj.pointer(4, ('other', 0, 0, 0, 2))
        self.assertRaises(ValueError, self.check, W.SERVICE, left, right)

    def test_reject_wrong_pool_target_on_both_sides(self):
        left, right = pool(self.before), pool(self.after)
        for obj in (left, right):
            obj.refs[0] = (144, 1, 8, ('other', 0, 0, 0, 2))
        self.assertRaises(ValueError, self.check, W.POOL, left, right)

    def test_reject_writable_frame_table(self):
        left, right = metadata(self.before), metadata(self.after)
        for obj in (left, right):
            obj.sections[1]['flags'] |= 0x80000000
        self.assertRaises(ValueError, self.check, W.FRAMES, left, right)


class RootTests(unittest.TestCase):
    def setUp(self):
        self.spans = [('first', 11), ('last', 4)]
        self.entry = Object(pack('<6Q', 0, 11, 0, 4, 2, 15))
        self.entry.label('boom_selected_provider_root_spans', 0)
        self.entry.label('boom_selected_provider_root_span_count', 32)
        self.entry.label('boom_selected_provider_root_cell_count', 40)
        for i, (name, _) in enumerate(self.spans):
            self.entry.pointer(i * 16, (name, 0, 0, 0, 2))
        self.dispatch = Object(pack('<Q', 12))
        self.dispatch.label('boom_probe_static_root_count', 0)
        self.dispatch.label('boom_probe_static_roots', 0, sid=2)
        self.classes = Object(pack('<Q', 9))
        self.classes.label('boom_java_class_root_count', 0)
        self.classes.label('boom_java_class_roots', 0, sid=2)
        self.classes.label('boom_java_class_loader_roots', 48, sid=2)
        self.classes.label('boom_java_class_module_roots', 64, sid=2)
        self.classes.label('boom_java_class_reverse', 72, sid=2, storage=3)

    def check(self):
        return R.verify(self.entry, self.dispatch, self.classes, self.spans,
                        static_cells=12, type_capacity=6, loader_cells=2, module_cells=1)

    def test_checked_local_reverse_index_boundary(self):
        self.assertEqual(self.check()['boom_selected_provider_root_cell_count'], 15)

    def test_misplaced_reverse_index_or_module_array(self):
        for index in (2, 3, 4):
            row = self.classes.symbols[index]
            self.classes.symbols[index] = (row[0], row[1] + 8, *row[2:])
            self.assertRaises(ValueError, self.check)
            self.classes.symbols[index] = row

    def test_swapped_pointer_with_unchanged_totals(self):
        self.entry.refs[0] = (0, 1, 8, self.entry.refs[1][3])
        self.assertRaises(ValueError, self.check)

    def test_reject_addend_missing_span_and_relocated_counter(self):
        for pos in (0, 8, 16, 24, 32, 40):
            self.entry.data[pos] ^= 1
            self.assertRaises(ValueError, self.check)
            self.entry.data[pos] ^= 1
        self.entry.pointer(32, ('other', 0, 0, 0, 2))
        self.assertRaises(ValueError, self.check)

    def test_reject_overrun_of_bss(self):
        for obj in (self.classes, self.dispatch):
            obj.sections[2]['size'] = 64
            self.assertRaises(ValueError, self.check)
            obj.sections[2]['size'] = 256

    def test_reject_stale_dynamic_counts(self):
        for obj in (self.classes, self.dispatch):
            obj.data[0] -= 1
            self.assertRaises(ValueError, self.check)
            obj.data[0] += 1
