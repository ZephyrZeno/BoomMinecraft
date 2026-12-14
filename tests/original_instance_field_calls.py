"""Source and layout tests for repeated instance field calls in an original method."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'field_calls', Path(__file__).resolve().parents[1] / 'scripts/original-instance-field-calls.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class InstanceCalls(unittest.TestCase):
    def setUp(self):
        self.code = bytes.fromhex('2ab40001572a2ab40002b50002b1')
        decl = dict(name='copy', descriptor='()V', access=1)
        self.method = dict(decl, UID=42, Class=4, declared_slot=0, Class_SHA256='a' * 64,
                           Code_SHA256=sha256(self.code).hexdigest(), Code_hex=self.code.hex(),
                           emitted_PCs=[0, 1, 4, 5, 6, 7, 10, 13])
        fields = [dict(name='count', descriptor='S', access=1), dict(name='items', descriptor='[LObject;', access=1)]
        self.pool = {i: dict(owner='List', name=r['name'], descriptor=r['descriptor'])
                     for i, r in enumerate(fields, 1)}
        self.raw = SimpleNamespace(name='List', methods=[decl], fields=fields, member=self.pool.get,
                                   code=lambda _: dict(bytes=self.code))
        self.maps, packed = [], []
        for i, width, offset in ((1, 8, 8), (0, 2, 16)):
            packed.append(dict(member=dict(fields[i], owner=4, index=i), reference=bool(i),
                               storage_bytes=width, offset=offset))
            self.maps.append(dict(id=30+i, declaring_class=4, declaring_field=i, storage_bytes=width,
                                  reference=bool(i), rows=[dict(receiver_class=4, offset=offset)]))
        candidate = {'class': 4, 'reference_prefix': 2, 'payload_bytes': 24, 'fields': packed}
        self.layout = dict(name='List', class_id=4, candidate=candidate, diagnostic=None, source_sha256='a' * 64)

    def plan(self):
        return F.plan(self.method, self.raw, self.layout, self.maps)

    def test_packed_slot_order_and_repeated_access(self):
        sites = self.plan()
        self.assertEqual([(s['PC'], s['opcode'], s['index'], s['offset']) for s in sites],
                         [(1, 180, 0, 16), (7, 180, 1, 8), (10, 181, 1, 8)])
        self.assertEqual(F.calls(sites), [
            dict(caller=42, PC=pc, end_PC=pc+3, label=f'boom_field_map{fid}')
            for pc, fid in [(1, 30), (7, 31), (10, 31)]])
        self.maps.reverse()
        self.assertEqual(self.plan(), sites)

    def test_trace_and_digest(self):
        self.method['emitted_PCs'].remove(10)
        with self.assertRaises(ValueError):
            self.plan()
        self.method['emitted_PCs'].insert(-1, 10)
        self.method['Code_SHA256'] = 'b' * 64
        with self.assertRaises(ValueError):
            self.plan()

    def test_inherited_and_volatile_not_accepted(self):
        self.pool[1]['owner'] = 'Base'
        with self.assertRaises(ValueError):
            self.plan()
        self.pool[1]['owner'] = 'List'
        self.raw.fields[0]['access'] |= 0x40
        self.layout['candidate']['fields'][1]['member']['access'] |= 0x40
        with self.assertRaises(ValueError):
            self.plan()

    def test_map_identity_and_offset(self):
        for key, value in [('id', 30), ('declaring_class', 5), ('storage_bytes', 4),
                           ('reference', False), ('rows', [dict(receiver_class=4, offset=0)])]:
            with self.subTest(key=key):
                saved = deepcopy(self.maps)
                self.maps[0][key] = value
                with self.assertRaises(ValueError):
                    self.plan()
                self.maps = saved

    def test_duplicate_receiver_or_missing_map(self):
        self.maps[0]['rows'].append(dict(receiver_class=4, offset=8))
        with self.assertRaises(ValueError):
            self.plan()
        self.maps.pop(0)
        with self.assertRaises(ValueError):
            self.plan()

    def test_reference_boundary_and_alignment(self):
        self.layout['candidate']['reference_prefix'] = 3
        with self.assertRaises(ValueError):
            self.plan()
        self.layout['candidate']['reference_prefix'] = 2
        self.layout['candidate']['fields'][1]['offset'] = 17
        self.maps[1]['rows'][0]['offset'] = 17
        with self.assertRaises(ValueError):
            self.plan()


if __name__ == '__main__':
    unittest.main()
