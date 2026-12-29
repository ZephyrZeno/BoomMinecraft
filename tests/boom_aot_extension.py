"""Test BoomAOT runtime directory binding, exact x64 service deltas and failed compositions."""
from hashlib import sha256
from struct import pack_into
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from boom_aot_registration import coff
from management_library import load
from normal_lambda_constant_pool_tail import base, pool


E = load('boom-aot-extension')
K = load('boom-aot-constant-pool')
W = load('boom-aot-stackwalk')
Z = load('boom-aot-metadata')


class PoolBytes(unittest.TestCase):
    def setUp(self):
        self.old = dict(type_capacity=1, constant_pool_entries=2, raw_CP_bytes=6)
        self.new = dict(type_capacity=2, constant_pool_entries=7, raw_CP_bytes=90)

    @staticmethod
    def service(meta, *, code=b'\x90\xc3', pointer=136, extra=None):
        raw = bytearray(160)
        pack_into('<4I', raw, 0, 0x4e435050, 1, meta['type_capacity'], meta['constant_pool_entries'])
        pack_into('<Q', raw, 144, meta['raw_CP_bytes'])
        refs = [(32, 'boom_constant_pool_directory'), (40, 'boom_constant_pool_entries'),
                (pointer, 'boom_constant_pool_bytes')]
        if extra:
            refs.append(extra)
        return E.T.Object(coff(('.rdata', raw, [(K.POOL, 0)], refs),
                               ('.text$mn', code, [('boom_pool_service', 0)], [])))

    def test_guarded_service_only_changes_dimensions(self):
        K.service_bytes(self.service(self.old), self.service(self.new), self.old, self.new)

    def test_wrong_instruction_rejected(self):
        with self.assertRaises(ValueError):
            K.service_bytes(self.service(self.old), self.service(self.new, code=b'\x91\xc3'), self.old, self.new)

    def test_stale_entry_count_or_raw_extent_rejected(self):
        for key in self.old:
            with self.subTest(key=key), self.assertRaises(ValueError):
                stale = dict(self.new, **{key: self.old[key]})
                K.service_bytes(self.service(self.old), self.service(stale), self.old, self.new)

    def test_relocated_raw_extent_rejected(self):
        def obj(meta):
            return self.service(meta, extra=(144, 'unrelated'))
        with self.assertRaises(ValueError):
            K.service_bytes(obj(self.old), obj(self.new), self.old, self.new)

    def test_raw_pointer_must_match_abi(self):
        with self.assertRaises(ValueError):
            K.service_bytes(self.service(self.old, pointer=128), self.service(self.new, pointer=128), self.old, self.new)

    def test_readonly_object_reproduced_without_combining_payloads(self):
        previous, meta = base()
        tail, recipe = K.CP._encode(meta, [pool(1)])
        parts, new = K.rom_parts(previous, meta, tail, recipe)
        payload = b''.join(parts)[64:64 + new['readonly_section_bytes']]
        full = K.CP.CP.rom_coff(payload, new)
        self.assertEqual(K.parts_digest(parts), dict(sha256=sha256(full).hexdigest(), size=len(full)))
        self.assertEqual(payload[:24], previous[64:88])

    def test_changed_class_tail_rejected(self):
        previous, meta = base()
        tail, recipe = K.CP._encode(meta, [pool(1)])
        with self.assertRaises(ValueError):
            K.rom_parts(previous, meta, tail + b'x', recipe)


class FrameCapacity(unittest.TestCase):
    def setUp(self):
        self.old = dict(type_capacity=5, method_capacity=21)
        self.new = dict(type_capacity=6, method_capacity=24)
        self.data = ''.join(prefix + str(self.old[key]) + '\n' for prefix, key in W.LIMITS) + ' ret\n'
        self.before = dict(coverage=dict(original=14, derived=4, unavailable=3, constructors=2,
                                         class_initializers=1, native=5), actual_sparse_Trace_rows=18)
        self.after = dict(coverage=dict(self.before['coverage'], derived=7, constructors=3), actual_sparse_Trace_rows=21)
        self.methods = [dict(name=name) for name in ('<init>', '$capture', 'accept')]

    def test_resize_exact_checks_only(self):
        other = ' cmp DWORD PTR [r10+20],5\n'
        expected = ''.join(prefix + str(self.new[key]) + '\n' for prefix, key in W.LIMITS)
        self.assertEqual(W.resize(self.data + other, self.old, self.new), expected + ' ret\n' + other)

    def test_ambiguous_and_missing_capacity_rejected(self):
        for source in (self.data * 2, self.data.replace('],21', '],20'), self.data.replace('],5', '],6')):
            with self.subTest(source=source), self.assertRaises(ValueError):
                W.resize(source, self.old, self.new)

    def test_bound_not_extended_rejected(self):
        with self.assertRaises(ValueError):
            W.resize(self.data, self.old, dict(self.new, method_capacity=21))

    def test_hidden_method_and_constructor_counts(self):
        W.check_counts(self.before, self.after, self.methods)

    def test_prior_frame_counts_may_not_change(self):
        for key in self.after['coverage']:
            changed = dict(self.after, coverage=dict(self.after['coverage'], **{key: 0}))
            with self.subTest(key=key), self.assertRaises(ValueError):
                W.check_counts(self.before, changed, self.methods)

    def test_sparse_count_must_advance(self):
        with self.assertRaises(ValueError):
            W.check_counts(self.before, dict(self.after, actual_sparse_Trace_rows=18), self.methods)


class Composition(unittest.TestCase):
    def test_missing_predecessor_rejected(self):
        with self.assertRaises(ValueError):
            Z.verify(None, extension='wrong')

    def test_different_component_collisions(self):
        a = SimpleNamespace(SYMBOLS={'r': ['foo']})
        b = SimpleNamespace(SYMBOLS={'r': ['bar']})
        with self.assertRaises(ValueError):
            E.roles_for(dict(a=a, b=b))

    def test_replaced_or_missing_physical_owner(self):
        ctx = E.Context.__new__(E.Context)
        ctx.build = dict(objects=['old'])
        ctx.owners = dict(test=dict(object='old', complete_COFF_equal=True))
        for objects in ([], ['other'], ['old', 'old']):
            ctx.previous = dict(objects=objects)
            with self.assertRaises(ValueError):
                ctx.owner('test')

    def test_repeated_replacement_rejected(self):
        ctx = E.Context.__new__(E.Context)
        ctx.build = ctx.previous = dict(objects=['old'])
        ctx.owners = dict(test=dict(object='old', complete_COFF_equal=True))
        ctx.units = {}
        unit = dict(role='test', object='current', previous='old', complete_COFF_equal=True)
        ctx.capture(unit)
        with self.assertRaises(ValueError):
            ctx.capture(unit)

    def test_direct_coff_needs_digest_and_complete_byte_matches(self):
        unit = dict(role='ROM', previous='old', object=dict(digest='right'), object_digest='right',
                    complete_byte_stream_digest_equal=True)
        with patch.object(E, 'checked', return_value='old'), \
                patch.object(E.B.COFF, 'link_symbols', return_value=({'label'}, set())):
            self.assertEqual(E.unchanged_symbols(unit, None, ['label'])['exports'], {'label'})
            for change in (dict(object_digest='different'), dict(complete_byte_stream_digest_equal=False),
                           dict(policy={'sites': 1})):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    E.unchanged_symbols(dict(unit, **change), None, ['label'])
