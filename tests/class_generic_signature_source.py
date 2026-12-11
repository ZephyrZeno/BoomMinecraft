"""Portable Classfile Signature provenance tests, not game execution."""
from pathlib import Path
import copy
import hashlib
import importlib.util
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('generic_signature_tests', ROOT/'scripts/class-generic-signature-source.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


def blob(name='p/Example', signature='Ljava/lang/Object;', attribute=True,
         duplicate=False, index=None, extra=b'', field_signature=False):
    cp = []
    def utf(value):
        if isinstance(value, str):
            value = [u[0] for u in struct.iter_unpack('<H', value.encode('utf-16-le', 'surrogatepass'))]
        encoded = bytearray()
        for u in value:
            if 0 < u <= 127: encoded.append(u)
            elif u <= 2047: encoded.extend((192 | u >> 6, 128 | u & 63))
            else: encoded.extend((224 | u >> 12, 128 | (u >> 6) & 63, 128 | u & 63))
        cp.append(b'\1'+struct.pack('>H', len(encoded))+encoded)
        return len(cp)
    def cls(value):
        n = utf(value)
        cp.append(b'\7'+struct.pack('>H', n))
        return len(cp)
    this, base = cls(name), cls('java/lang/Object')
    attr, value = utf('Signature'), utf(signature)
    payload = struct.pack('>H', value if index is None else index)+extra
    entry = struct.pack('>HI', attr, len(payload))+payload
    field = b''
    if field_signature:
        field = struct.pack('>4H', 1, utf('field'), utf('Ljava/lang/Object;'), 1)+entry
    return (b'\xca\xfe\xba\xbe\0\0\0A'+struct.pack('>H', len(cp)+1)+b''.join(cp)
            +struct.pack('>5H', 0x21, this, base, 0, int(field_signature))+field
            +struct.pack('>2H', 0, int(attribute)*(1+int(duplicate)))
            +(entry*(1+int(duplicate)) if attribute else b''))


def original(i, data, loader='bootstrap'):
    return dict(id=i, name='p/Example', access=0x21,
                origin=dict(loader=loader, sha256=hashlib.sha256(data).hexdigest()))


def generated(i, data):
    return dict(type_id=i, raw_class_name='p/Example', class_file={'fixture': True},
                source_sha256=hashlib.sha256(data).hexdigest(), class_mirror=dict(loader=2))


class GenericSignatureTests(unittest.TestCase):
    def test_exact_generic_grammar_is_not_erased(self):
        text = '<T:Ljava/lang/Object;>Ljava/lang/Object;Ljava/lang/Comparable<TT;>;'
        self.assertEqual(F.parse(blob(signature=text), 'p/Example')['utf16'], list(map(ord, text)))

    def test_absent_is_null(self):
        result = F.parse(blob(attribute=False), 'p/Example')
        self.assertEqual((result['state'], result['utf16'], result['signature_index']), (1, [], None))

    def test_field_signature_does_not_supply_class_signature(self):
        result = F.parse(blob(attribute=False, field_signature=True), 'p/Example')
        self.assertEqual(result['state'], 1)

    def test_present_empty_is_not_absent(self):
        result = F.parse(blob(signature=''), 'p/Example')
        self.assertEqual((result['state'], result['utf16']), (2, []))

    def test_malformed_grammar_remains_for_reflection_parser(self):
        text = 'not a signature!'
        self.assertEqual(F.parse(blob(signature=text), 'p/Example')['utf16'], list(map(ord, text)))

    def test_modified_utf8_preserves_nul_and_unpaired_surrogates(self):
        units = [0, 255, 256, 0x4e2d, 0xd83d, 0xde80, 0xd800]
        self.assertEqual(F.parse(blob(signature=units), 'p/Example')['utf16'], units)

    def test_duplicate_trailing_zero_wrong_tag_and_out_of_range_are_rejected(self):
        for options in [dict(duplicate=True), dict(extra=b'\0'), dict(index=0), dict(index=2), dict(index=65535)]:
            with self.subTest(options=options), self.assertRaises(ValueError):
                F.parse(blob(**options), 'p/Example')

    def test_truncated_classfile_and_wrong_class_name_are_rejected(self):
        with self.assertRaises(ValueError): F.parse(blob()[:-1], 'p/Example')
        with self.assertRaises(ValueError): F.parse(blob(), 'p/Other')

    def test_equal_names_in_distinct_loaders_have_distinct_signatures(self):
        data = [blob(signature='A'), blob(signature='B')]
        classes = [original(0, data[0]), original(1, data[1], 'application')]
        types = [dict(id=r['id'], kind=1, name=r['name'], source_sha256=r['origin']['sha256']) for r in classes]
        model = F.catalogue(2, types, classes, [], lambda c: data[c['id']])
        self.assertEqual([r['utf16'] for r in model['rows']], [[65], [66]])
        self.assertNotEqual(model['rows'][0]['source']['loader'], model['rows'][1]['source']['loader'])

    def test_primitive_array_and_unknown_metadata_are_separate(self):
        model = F.catalogue(3, [dict(id=0, kind=0, name='I'), dict(id=1, kind=3, name='[I')], [], [], lambda c: None)
        self.assertEqual([r['state'] for r in model['rows']], [1, 1, 0])
        self.assertTrue(model['missing_metadata_is_not_NULL'])

    def test_original_digest_and_type_identity_are_checked(self):
        data = blob()
        row = original(0, data)
        typ = dict(id=0, kind=1, name=row['name'], source_sha256=row['origin']['sha256'])
        with self.assertRaises(ValueError): F.catalogue(1, [typ], [row], [], lambda c: blob(signature='X'))
        typ['name'] = 'p/Other'
        with self.assertRaises(ValueError): F.catalogue(1, [typ], [row], [], lambda c: data)

    def test_generated_class_uses_actual_classfile(self):
        data = blob(signature='G')
        self.assertEqual(F.catalogue(1, [], [], [generated(0, data)], lambda c: data)['rows'][0]['utf16'], [71])

    def test_hidden_runtime_suffix_is_not_part_of_raw_name(self):
        self.assertEqual(F.raw_name(dict(runtime_class_name='p.Example/0x0000000000000123')), 'p/Example')
        with self.assertRaises(ValueError): F.raw_name(dict(runtime_class_name='p.Example/0x123'))

    def test_empty_signature_and_unavailable_encode_differently(self):
        data = blob(signature='')
        model = F.catalogue(2, [], [], [generated(1, data)], lambda c: data)
        rows, arena = F.encode(model)
        self.assertEqual(struct.unpack_from('<IIQ', rows), (0, 0, 0))
        self.assertEqual(struct.unpack_from('<IIQ', rows, 16), (2, 0, 0))
        self.assertEqual(arena, b'')
        for units in ([True], [-1], [65536]):
            invalid = copy.deepcopy(model)
            invalid['rows'][1]['utf16'] = units
            with self.assertRaises(ValueError): F.encode(invalid)

    def test_append_preserves_prefix_and_requires_complete_ledger(self):
        model = F.catalogue(1, [dict(id=0, kind=0, name='I')], [], [], lambda c: None)
        data = blob(signature='Z')
        row = generated(1, data)
        old = dict(type_capacity=1, all_slots=[], all_normal_additions=[], all_named_additions=[])
        new = dict(old, old_type_capacity=1, type_capacity=2, all_named_additions=[row])
        result = F.append_generated(model, old, new, [row], lambda c: data)
        self.assertEqual(result['rows'][0], model['rows'][0])
        self.assertEqual(result['rows'][1]['utf16'], [90])
        with self.assertRaises(ValueError): F.append_generated(model, old, new, [], lambda c: data)

    def test_redefinition_requires_invalidation(self):
        model = F.catalogue(1, [dict(id=0, kind=0, name='I')], [], [], lambda c: None)
        data = blob()
        row = generated(1, data)
        old = dict(type_capacity=1, all_slots=[dict(type_id=0)], all_normal_additions=[], all_named_additions=[])
        new = dict(old, old_type_capacity=1, type_capacity=2, all_slots=[dict(type_id=99)], all_named_additions=[row])
        with self.assertRaises(ValueError): F.append_generated(model, old, new, [row], lambda c: data)


if __name__ == '__main__': unittest.main()
