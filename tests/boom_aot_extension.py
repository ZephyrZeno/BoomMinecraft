"""Test BoomAOT runtime directory binding, exact x64 service deltas and failed compositions."""
from hashlib import sha256
from struct import pack, pack_into
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from boom_aot_registration import coff
from management_library import load
from normal_lambda_constant_pool_tail import base, pool


E = load('boom-aot-extension')
K = load('boom-aot-constant-pool')
W = load('boom-aot-stackwalk')
Q = load('boom-aot-class-queries')
D = load('boom-aot-method-dispatch')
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
            self.assertEqual(E.physical_symbols(unit, None, ['label'])['exports'], {'label'})
            for change in (dict(object_digest='different'), dict(complete_byte_stream_digest_equal=False),
                           dict(policy={'sites': 1})):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    E.physical_symbols(dict(unit, **change), None, ['label'])


class ClassQueries(unittest.TestCase):
    @staticmethod
    def directory(*, offset=112, missing=False):
        data = bytearray(120)
        pack_into('<4I', data, 0, 0x43464943, 1, 80, 2)
        pack_into('<4I', data, 56, 2, 16, 90, 0)
        data[80:] = pack('<IIQIIQII', 1, 1, 0, 1, 1, 1, 7, 9)
        refs = [(16, 'rows')] + ([] if missing else [(48, 'ids')])
        result = E.T.Object(coff(('.rdata', data, [(Q.SYMBOLS[Q.INTERFACES][0], 0)], refs)))
        for key, (name, *_) in result.symbols.items():
            if name in ('rows', 'ids'):
                result.symbols[key] = (name, 80 if name == 'rows' else offset, 1, 0, 3)
        return result

    def test_interface_append_keeps_receiver_order(self):
        data, _ = Q.directory(self.directory(), Q.INTERFACES, 2)
        actual = Q.append(Q.INTERFACES, data, 2, 1)
        self.assertEqual(actual[12:16], pack('<I', 3))
        self.assertEqual(actual[56:60], pack('<I', 3))
        self.assertEqual(actual[80:112], data[80:112])
        self.assertEqual(actual[112:], pack('<IIQIII', 1, 1, 2, 7, 9, 1))

    def test_detached_arena_or_missing_pointer_rejected(self):
        for obj in (self.directory(offset=96), self.directory(missing=True)):
            with self.assertRaises(ValueError):
                Q.directory(obj, Q.INTERFACES, 2)

    def test_bad_capacity_or_header_rejected(self):
        with self.assertRaises(ValueError):
            Q.directory(self.directory(), Q.INTERFACES, 3)
        with self.assertRaises(ValueError):
            Q.directory(self.directory(), Q.PERMITTED, 2)

    def test_unqualified_or_recursive_interface_rejected(self):
        data, _ = Q.directory(self.directory(), Q.INTERFACES, 2)
        for interface in (0, -1, 2, 3):
            with self.assertRaises(ValueError):
                Q.append(Q.INTERFACES, data, 2, interface)

    def test_incomplete_direct_interface_ids_rejected(self):
        data, _ = Q.directory(self.directory(), Q.INTERFACES, 2)
        with self.assertRaises(ValueError):
            Q.append(Q.INTERFACES, data[:-4], 2, 1)

    def test_absent_metadata_keeps_prior_arena(self):
        for role in (Q.SIMPLE, Q.GENERIC, Q.RAW, Q.PERMITTED):
            header = Q.LAYOUTS[role][1]
            before = bytes(header) + b'X' * 32 + b'payload'
            actual = Q.append(role, before, 2, 1)
            self.assertEqual(actual[header:], b'X' * 32 + pack('<IIQ', 1, 0, 0) + b'payload')


class DispatchBinding(unittest.TestCase):
    model = dict(rows=[dict(method_uid=3, holder=7, table_id=9)], type_capacity=8, method_capacity=6,
                 source_epoch=1, namespace_token=2)

    @staticmethod
    def directory(*, table=9, holder=7, wrong_branch=False, offset=80, extra=False):
        name = 'boom_mhn_virtual_dispatch_3'
        raw = pack('<4I24xQQIII28x', 0x4456484d, 1, 64, 1, 1, 2, 8, 6, 3)
        data = [(16, 'boom_mhn_method_pool'), (24, 'boom_mhn_virtual_pool'), (32, 'midv_directory_rows'),
                (72, name), (80, 'boom_t7'), (88, 'boom_t' + str(holder))]
        code = bytearray.fromhex('4c8d05000000004c8d0d00000000e900000000')
        if wrong_branch:
            code[14] = 0xe8
        refs = [(3, 'boom_batch_vtable' + str(table)), (10, 'midv_constraints_3'), (15, 'boom_batch_virtual_invoke')]
        if extra:
            refs.append(refs[-1])
        result = E.T.Object(coff(('.text$mn', code, [(name, 0)], []),
                                 ('.rdata', raw, [(D.PREFIX['virtual'] + 'directory', 0)], [])))
        result.public[name] = (name, 0, 1, 32, 2)
        result.sections[1]['flags'] = 0x60000020
        local = {name: result.public[name], 'midv_directory_rows': ('midv_directory_rows', 64, 2, 0, 3),
                 'midv_constraints_3': ('midv_constraints_3', offset, 2, 0, 3)}

        def relocations(part):
            rows, kind, width = (refs, 4, 4) if part['id'] == 1 else (data, 1, 8)
            for pos, label in rows:
                yield pos, kind, width, local.get(label, (label, 0, 0, 0, 2))

        result.relocations = relocations
        return result

    def test_directory_matches_tail_jump_and_constraints(self):
        D.physical(self.directory(), 'virtual', self.model)

    def test_wrong_dispatch_relocations_rejected(self):
        for arg in (dict(table=8), dict(holder=8), dict(offset=72), dict(extra=True)):
            with self.subTest(arg=arg), self.assertRaises(ValueError):
                D.physical(self.directory(**arg), 'virtual', self.model)

    def test_tail_call_cannot_become_a_call(self):
        with self.assertRaises(ValueError):
            D.physical(self.directory(wrong_branch=True), 'virtual', self.model)

    def test_wrong_epoch_or_namespace_rejected(self):
        for key in ('source_epoch', 'namespace_token', 'method_capacity', 'type_capacity'):
            with self.assertRaises(ValueError):
                D.physical(self.directory(), 'virtual', dict(self.model, **{key: 99}))

    def test_reused_holder_does_not_add_an_import(self):
        new = dict(rows=self.model['rows'] + [dict(method_uid=4, holder=7, table_id=22)])
        self.assertEqual(D.delta('interface', self.model, new),
                         dict(exports=['boom_mhn_interface_dispatch_4'], imports=['boom_batch_vtable22']))

    def test_lost_dispatch_binding_rejected(self):
        with self.assertRaises(ValueError):
            D.delta('virtual', self.model, dict(rows=[]))

    def test_partial_extension_must_be_contiguous(self):
        steps = dict(first=1, second=2, third=3)
        self.assertEqual(E.prefix(steps, dict(second=0, first=0)), dict(first=1, second=2))
        for invalid in ({}, dict(second=0), dict(first=0, third=0), steps):
            with self.assertRaises(ValueError):
                E.prefix(steps, invalid)

    def test_undeclared_extension_symbols_rejected(self):
        ctx = E.Context.__new__(E.Context)
        ctx.owner = lambda role: dict(object='old')
        ctx.streamed = lambda *a, **kw: dict(add_exports=['entry'], add_imports=['ref'], removed_imports=[])
        ctx.folder, ctx.assembler, ctx.reserve = 'dst', 'as', 1
        for allowed in ({}, dict(exports=['entry']), dict(imports=['ref'])):
            with self.assertRaises(ValueError):
                ctx.pair('role', b'code', **allowed)
