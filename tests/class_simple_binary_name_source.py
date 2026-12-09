"""Portable raw-attribute and identity checks, not original game execution."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('simple_binary_tests', ROOT/'scripts/class-simple-binary-name-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def blob(name='p/Outer$Inner', own=True, simple=(73, 110, 110, 101, 114),
         outer=True, extra=False, duplicate=False, trailing=False, attribute=True):
    cp = []
    def utf(units):
        if isinstance(units, str):
            raw = units.encode('utf-16-le', 'surrogatepass')
            units = [v[0] for v in struct.iter_unpack('<H', raw)]
        encoded = bytearray()
        for u in units:
            if 0 < u <= 127:encoded.append(u)
            elif u <= 2047:encoded.extend((192 | u >> 6, 128 | u & 63))
            else:encoded.extend((224 | u >> 12, 128 | (u >> 6) & 63, 128 | u & 63))
        cp.append(b'\1'+struct.pack('>H', len(encoded))+encoded)
        return len(cp)
    def cls(text):
        index = utf(text)
        cp.append(b'\7'+struct.pack('>H', index))
        return len(cp)
    this, base, enclosing = cls(name), cls('java/lang/Object'), cls('p/Outer')
    attr = utf('InnerClasses')
    simple_index = utf(simple) if simple is not None else 0
    rows = []
    if extra:rows.append((enclosing, 0, utf('Other'), 0x19))
    if own:rows.append((this, enclosing if outer else 0, simple_index, 1))
    if duplicate:rows.append(rows[-1])
    data = struct.pack('>H', len(rows))+b''.join(struct.pack('>4H', *r) for r in rows)+(b'\0' if trailing else b'')
    attributes = struct.pack('>HI', attr, len(data))+data if attribute else b''
    return (b'\xca\xfe\xba\xbe\0\0\0A'+struct.pack('>H', len(cp)+1)+b''.join(cp)+
            struct.pack('>7H', 0x21, this, base, 0, 0, 0, int(attribute))+attributes)


def original(i, name, data, loader='bootstrap'):
    return dict(id=i, name=name, access=0x21, origin=dict(loader=loader, sha256=hashlib.sha256(data).hexdigest()))


class SimpleBinaryNameTests(unittest.TestCase):
    def test_top_level_and_foreign_entries_do_not_invent_simple_names(self):
        for data in (blob(own=False), blob(own=False, extra=True), blob(attribute=False)):
            self.assertEqual(F.parse(data, 'p/Outer$Inner')['state'], 1)

    def test_member_uses_original_name_not_dollar_splitting(self):
        data = blob(name='p/Unrelated$123', simple=[78, 97, 109, 101])
        self.assertEqual(F.parse(data, 'p/Unrelated$123')['utf16'], [78, 97, 109, 101])

    def test_local_class_does_not_require_outer_index_or_outer_loading(self):
        result = F.parse(blob(outer=False), 'p/Outer$Inner')
        self.assertEqual(result['state'], 2)
        self.assertEqual(result['own']['outer_index'], 0)

    def test_anonymous_zero_index_returns_null_not_an_empty_string(self):
        result = F.parse(blob(simple=None), 'p/Outer$Inner')
        self.assertEqual((result['state'], result['utf16']), (1, []))

    def test_modified_utf8_retains_utf16_units(self):
        units = [0x00ff, 0x0100, 0x4e2d, 0xd83d, 0xde80, 0xd800]
        self.assertEqual(F.parse(blob(simple=units), 'p/Outer$Inner')['utf16'], units)

    def test_ambiguous_trailing_and_empty_name_attributes_are_rejected(self):
        for args in [dict(duplicate=True), dict(trailing=True), dict(simple=[])]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                F.parse(blob(**args), 'p/Outer$Inner')

    def test_wrong_own_class_name_is_rejected(self):
        with self.assertRaises(ValueError):F.parse(blob(), 'p/Other')

    def test_same_binary_names_in_different_loaders_keep_distinct_rows(self):
        a, b = blob(simple=[65]), blob(simple=[66])
        originals = [original(0, 'p/Outer$Inner', a), original(1, 'p/Outer$Inner', b, 'application')]
        types = [dict(id=r['id'], kind=1, name=r['name'], source_sha256=r['origin']['sha256']) for r in originals]
        m = F.catalogue(2, types, originals, [], lambda c: [a, b][c['id']])
        self.assertEqual([r['utf16'] for r in m['rows']], [[65], [66]])
        self.assertNotEqual(m['rows'][0]['source']['loader'], m['rows'][1]['source']['loader'])

    def test_primitive_array_and_unknown_id_are_separate_states(self):
        m = F.catalogue(3, [dict(id=0, kind=0, name='I'), dict(id=1, kind=3, name='[I')], [], [], lambda c: None)
        self.assertEqual([r['state'] for r in m['rows']], [1, 1, 0])
        self.assertEqual(m['unavailable_rows'], [2])

    def test_wrong_original_bytes_and_type_binding_are_rejected(self):
        data = blob()
        row = original(0, 'p/Outer$Inner', data)
        typ = dict(id=0, kind=1, name=row['name'], source_sha256=row['origin']['sha256'])
        with self.assertRaises(ValueError):F.catalogue(1, [typ], [row], [], lambda c: blob(simple=[66]))
        typ['name'] = 'p/Other'
        with self.assertRaises(ValueError):F.catalogue(1, [typ], [row], [], lambda c: data)

    def test_generated_class_uses_its_own_raw_attributes(self):
        data = blob(simple=[71])
        row = dict(type_id=0, raw_class_name='p/Outer$Inner', class_file={'fixture': True},
                   source_sha256=hashlib.sha256(data).hexdigest(), class_mirror=dict(loader=2))
        m = F.catalogue(1, [], [], [row], lambda c: data)
        self.assertEqual(m['rows'][0]['utf16'], [71])

    def test_reserved_hidden_name_is_bound_back_to_the_original_classfile(self):
        self.assertEqual(F.raw_name(dict(runtime_class_name='p.Outer$Inner/0x0000000000000123')),
                         'p/Outer$Inner')
        for name in ('p.Outer$Inner', 'p.Outer$Inner/0x123', 'p.Outer$Inner/garbage'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                F.raw_name(dict(runtime_class_name=name))

    def test_encoder_preserves_full_prefix_and_rejects_synthetic_values(self):
        m = F.catalogue(1, [dict(id=0, kind=0, name='I')], [], [], lambda c: None)
        old, _ = F.encode(m)
        m['rows'].append(dict(type_id=1, state=2, utf16=[65, 0x4e2d], source=dict(kind='Classfile')))
        m['type_capacity'] = 2
        rows, arena = F.encode(m)
        self.assertEqual(rows[:16], old)
        self.assertEqual(struct.unpack_from('<IIQ', rows, 16), (2, 2, 0))
        self.assertEqual(arena, b'A\0\x2d\x4e')
        for change in ('state', 'source', 'type_id'):
            bad = copy.deepcopy(m)
            if change == 'state':bad['rows'][0]['utf16'] = [65]
            elif change == 'source':bad['rows'][1]['source']['kind'] = 'guessed'
            else:bad['rows'][1]['type_id'] = 0
            with self.subTest(change=change), self.assertRaises(ValueError):F.encode(bad)

    def test_namespace_append_keeps_old_rows_and_text_exact(self):
        model = F.catalogue(1, [dict(id=0, kind=0, name='I')], [], [], lambda c: None)
        data = blob(simple=[90])
        row = dict(type_id=1, raw_class_name='p/Outer$Inner', class_file={'fixture': True},
                   source_sha256=hashlib.sha256(data).hexdigest(), class_mirror=dict(loader=2))
        old = dict(type_capacity=1, all_slots=[], all_normal_additions=[], all_named_additions=[])
        new = dict(old, old_type_capacity=1, type_capacity=2, all_named_additions=[row])
        result = F.append_generated(model, old, new, [row], lambda c: data)
        self.assertEqual(result['rows'][0], model['rows'][0])
        self.assertEqual(result['rows'][1]['utf16'], [90])
        self.assertEqual(model['type_capacity'], 1)

    def test_changed_old_source_and_incomplete_append_are_rejected(self):
        model = F.catalogue(1, [dict(id=0, kind=0, name='I')], [], [], lambda c: None)
        old = dict(type_capacity=1, all_slots=[dict(type_id=0)], all_normal_additions=[], all_named_additions=[])
        new = dict(old, old_type_capacity=1, type_capacity=2, all_slots=[dict(type_id=99)])
        with self.assertRaises(ValueError):F.append_generated(model, old, new, [], lambda c: None)
        new = dict(old, old_type_capacity=0, type_capacity=2)
        with self.assertRaises(ValueError):F.append_generated(model, old, new, [], lambda c: None)
        data = blob(simple=[90])
        row = dict(type_id=1, raw_class_name='p/Outer$Inner', class_file={'fixture': True},
                   source_sha256=hashlib.sha256(data).hexdigest(), class_mirror=dict(loader=2))
        new = dict(old, old_type_capacity=1, type_capacity=2,
                   all_slots=[dict(type_id=99)], all_named_additions=[row])
        with self.assertRaises(ValueError):F.append_generated(model, old, new, [row], lambda c: data)
        new['all_slots'] = copy.deepcopy(old['all_slots'])
        new['all_named_additions'] = [dict(row, source_sha256='0'*64)]
        with self.assertRaises(ValueError):F.append_generated(model, old, new, [row], lambda c: data)


if __name__ == '__main__':unittest.main()
