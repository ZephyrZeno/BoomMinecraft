"""Callback allocation and lexical table checks with independent runtime slot and COFF fixtures."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from struct import pack
from unittest.mock import patch
import unittest


spec = spec_from_file_location('storage_test', Path(__file__).resolve().parents[1] / 'scripts/boom-aot-storage.py')
S = module_from_spec(spec)
spec.loader.exec_module(S)
D = S.B._load('boom-aot-demand-allocation')


class AllocationSlots(unittest.TestCase):
    def setUp(self):
        pointers = {str(i): f'pointer_{i}' for i in range(16, 152, 8)}
        pointers.update({'56': 'boom_unsafe_allocate_instance_index', '64': 'boom_layout0', '80': 'boom_class2',
                         '88': 'boom_layout2', '112': 'boom_class3', '120': 'boom_layout3'})
        ids = dict(Unsafe=0, Class=1, InstantiationException=2, IllegalAccessException=3)
        self.base = dict(type_capacity=4, source_epoch=1, namespace_token=2, pointer_fields=pointers, type_IDs=ids,
                         pool_symbol='boom_unsafe_allocate_instance_pool', index=[0, None, 80, 40], normal_runtime_rows=3)
        self.rows = [dict(type_id=i, kind=0, tag_symbol=f'boom_layout{i}', primitive_tag=None, shift=0,
                          reference_prefix=0, payload_bytes=8) for i in (0, 3, 2, 4)]

    def test_offset_matches_runtime_row_not_type_number(self):
        result = S.allocation_model(self.base, self.rows, 5)
        self.assertEqual(result['index'], [0, None, 80, 40, 120])
        self.assertEqual(result['pointer_fields'], self.base['pointer_fields'])
        self.assertEqual(result['normal_runtime_rows'], 4)
        self.assertEqual(self.base['index'], [0, None, 80, 40])

    def batch_model(self, ids=(0, 3, 2, 4, 5), first_size=8):
        ns = dict(old_type_capacity=4, type_capacity=6, old_runtime_rows=3, runtime_rows=5,
                  new_normal_additions=[dict(type_id=4), dict(type_id=5)])
        asm = 'boom_batch_runtime_rows LABEL BYTE\n'
        for i in ids:
            asm += (f' QWORD OFFSET boom_layout{i},OFFSET boom_t{i}\n DWORD {i},0\n'
                    f' QWORD {first_size if i == 0 else 8}\n DWORD 0,0\n')
        data = (asm + 'END\n').encode('ascii')
        digest = dict(sha256=sha256(data).hexdigest())
        types = dict(sources=[dict(role=D.Z.ROWS, projected_digest=digest)],
                     units=[dict(role=D.Z.ROWS, complete_COFF_equal=True, projected_sha256=digest['sha256'])])
        with patch.object(D.Z, 'materialize', return_value=data):
            return D.allocation_source(dict(self.base, rows_symbol='boom_batch_runtime_rows'), self.rows[:3], types, ns)

    def test_batch_layout_offset_uses_physical_slot(self):
        model, rows, _ = self.batch_model()
        self.assertEqual(model['index'], [0, None, 80, 40, 120, 160])
        self.assertEqual(rows[:3], self.rows[:3])

    def test_batch_layout_rejects_changed_prefix_and_reordered_classes(self):
        with self.assertRaisesRegex(ValueError, 'preserve'):
            self.batch_model(first_size=16)
        with self.assertRaisesRegex(ValueError, 'preserve'):
            self.batch_model(ids=(0, 3, 2, 5, 4))

    def test_static_directory_requires_current_dispatch_owner(self):
        dispatch = dict(object='before', projected_sha256='prior')
        owner = dict(role=D.R.DISPATCH, object='after', previous='before', projected_sha256='updated',
                     complete_COFF_equal=True)
        receivers = dict(units=[owner], counters=dict(boom_probe_static_root_count=5))
        previous = dict(root_cells=4, field_capacity=3, type_capacity=4)
        ns = dict(old_field_capacity=3, old_type_capacity=4)
        proposal = dict(static=dict(roots_before=4, roots_after=5, dispatch_sha256='prior',
                                    fields=dict(root_cells=5, additions=[], records=[])))
        for objects in (['before'], [], ['after', 'after']):
            with self.assertRaisesRegex(ValueError, 'Different class storage'):
                D.static_source(previous, dict(unit=dispatch), proposal, receivers, ns, objects)

    def test_no_promoting_empty_slot(self):
        self.rows.append(dict(self.rows[-1], type_id=1, tag_symbol='boom_layout1'))
        with self.assertRaises(ValueError):
            S.allocation_model(self.base, self.rows, 5)

    def test_no_reordered_rows(self):
        self.rows[1], self.rows[2] = self.rows[2], self.rows[1]
        with self.assertRaises(ValueError):
            S.allocation_model(self.base, self.rows, 5)

    def test_no_missing_callback_layout(self):
        with self.assertRaises(ValueError):
            S.allocation_model(self.base, self.rows[:-1], 5)

    def test_wrong_layout_target(self):
        self.rows[-1]['tag_symbol'] = 'boom_layout3'
        with self.assertRaises(ValueError):
            S.allocation_model(self.base, self.rows, 5)


class Directory:
    def __init__(self, role, n):
        pool, magic, label, _ = S.LEXICAL[role]
        self.pool = pool
        self.section = dict(id=3)
        self.symbols = {0: (label, 32, 3, 0, 3)}
        header = pack('<4IQQ', int(magic[:-1], 16), 1, n, 32, 0, 0)
        self.rows = bytearray(header + pack('<II3Q', 0, 0xffffffff, 0, 0, 0) * n)
        self.refs = [(16, 1, 8, self.symbols[0]), (40, 1, 8, ('old_reference', 0, 0, 0, 2))]

    def location(self, name, extent):
        if name != self.pool or extent > len(self.rows):
            raise ValueError('Unknown directory')
        return self.section, 0

    def bytes(self, section, pos, size):
        return self.rows[pos:pos + size]

    def data(self, name, pos, size):
        part, base = self.location(name, pos + size)
        return self.bytes(part, base + pos, size)

    def relocations(self, section):
        return iter(self.refs)


class LexicalRows(unittest.TestCase):
    def setUp(self):
        self.role = 'enclosing-method-service'
        self.old = Directory(self.role, 1)
        self.current = Directory(self.role, 2)

    def verify(self):
        return S.check_lexical(self.role, self.old, self.current, 2)

    def test_absent_lexical_owner(self):
        for role in S.LEXICAL:
            result = S.check_lexical(role, Directory(role, 1), Directory(role, 2), 2)
            self.assertEqual(result, dict(rows=2, retained_relocations=1))

    def test_batched_absent_rows_and_reversible_source(self):
        ns = dict(old_type_capacity=2, type_capacity=5, new_normal_additions=[dict(type_id=i) for i in (2, 3, 4)])
        for role, (pool, magic, label, empty) in S.LEXICAL.items():
            header = f'{pool} DWORD {magic},1,2,32\n{label} LABEL BYTE\n'.encode('ascii')
            tail = b'boom_test PROC FRAME\n ret\nboom_test ENDP\nEND\n'
            before = header + 2 * empty + tail
            data, proof = S.append_lexical(role, dict(role=role, object='previous'), before, ns)
            self.assertEqual(data, header.replace(b',1,2,32', b',1,5,32') + 5 * empty + tail)
            self.assertEqual(proof['rows'], 3)
            self.assertTrue(proof['plan']['exact_complete_source_inverse'])
            result = S.check_lexical(role, Directory(role, 2), Directory(role, 5), 5, added=3)
            self.assertEqual(result, dict(rows=5, retained_relocations=1))

    def test_no_skipped_or_repeated_types(self):
        pool, magic, label, empty = S.LEXICAL[self.role]
        header = f'{pool} DWORD {magic},1,1,32\n{label} LABEL BYTE\n'.encode('ascii')
        owner = dict(role=self.role, object='previous')
        before = header + empty + b'boom_test PROC FRAME\n ret\nboom_test ENDP\nEND\n'
        for ids in ((1, 3), (1, 1), (1,), (2, 1)):
            ns = dict(old_type_capacity=1, type_capacity=3, new_normal_additions=[dict(type_id=i) for i in ids])
            with self.assertRaises(ValueError):
                S.append_lexical(self.role, owner, before, ns)

    def test_invalid_batch_count_and_mutated_middle(self):
        current = Directory(self.role, 4)
        for count in (0, -1, True, 1, 2, 4, 5):
            with self.assertRaises(ValueError):
                S.check_lexical(self.role, self.old, current, 4, added=count)
        current.rows[32 + 2 * 32] = 1
        with self.assertRaises(ValueError):
            S.check_lexical(self.role, self.old, current, 4, added=3)

    def test_stale_header(self):
        self.current.rows[8] = 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_detached_row_pointer(self):
        self.current.refs.pop(0)
        with self.assertRaises(ValueError):
            self.verify()

    def test_nonzero_directory_addend(self):
        self.current.rows[16] = 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_existing_owner_unchanged(self):
        self.current.rows[36] = 2
        with self.assertRaises(ValueError):
            self.verify()

    def test_unexpected_owner_pointer(self):
        self.current.refs.append((72, 1, 8, ('unexpected', 0, 0, 0, 2)))
        with self.assertRaises(ValueError):
            self.verify()

    def test_changed_original_target(self):
        self.current.refs[-1] = (40, 1, 8, ('substituted', 0, 0, 0, 2))
        with self.assertRaises(ValueError):
            self.verify()
