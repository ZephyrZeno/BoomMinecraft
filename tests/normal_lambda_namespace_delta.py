"""Round trips for the append-only normal Lambda namespace representation."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'lambda_delta', Path(__file__).resolve().parents[1] / 'scripts/normal-lambda-namespace-delta.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


def record(cid, uid, fields):
    return dict(type_id=cid, methods=[dict(id=uid + n) for n in range(3)],
                layout=dict(fields=[dict(name=name) for name in fields]))


class NamespaceDelta(unittest.TestCase):
    def setUp(self):
        old = record(14, 96, ['字段'])
        self.prior = dict(schema=D.BASE_SCHEMA, old_namespace=None, normal_additions=[old],
                          all_normal_additions=[old], new_normal_additions=[old], all_slots=[3],
                          all_named_additions=[dict(type_id=10)], new_ordinary_classes=1,
                          new_ordinary_methods=3, linked=False, fullGame=False,
                          type_capacity=15, method_capacity=99, field_capacity=21, runtime_rows=12,
                          old_type_capacity=14, old_method_capacity=96, old_field_capacity=20,
                          old_runtime_rows=11)
        self.base = dict(path='parent.json', digest=D.digest(self.prior))
        extra = [record(15, 99, []), record(16, 102, ['a', 'b'])]
        self.current = copy.deepcopy(self.prior)
        for name in D.LEDGERS:
            self.current[name].extend(extra)
        self.current.update(old_namespace=self.base, new_normal_additions=extra,
                            new_ordinary_classes=2, new_ordinary_methods=6,
                            type_capacity=17, method_capacity=105, field_capacity=23,
                            runtime_rows=14, old_type_capacity=15, old_method_capacity=99,
                            old_field_capacity=21, old_runtime_rows=12)

    def encode(self):
        return D.encode(self.base, self.prior, self.current)

    def read(self, ref):
        self.assertEqual(ref, self.base)
        return self.prior

    def test_round_trip_and_no_duplicate_ledgers(self):
        raw = json.dumps(self.encode(), ensure_ascii=False)
        self.assertNotIn('字段', raw)
        delta = json.loads(raw)
        self.assertTrue(set(D.LEDGERS).isdisjoint(delta['changes']))
        recovered = D.restore(delta, self.read)
        self.assertEqual(recovered, self.current)
        self.assertEqual(D.digest(recovered), D.digest(self.current))
        self.assertEqual(self.base['digest'], D.digest(self.prior))
        self.assertFalse(recovered['linked'] or recovered['fullGame'])

    def test_wrong_parent(self):
        delta = self.encode()
        self.prior['all_slots'].append(4)
        with self.assertRaisesRegex(ValueError, 'parent'):
            D.restore(delta, self.read)

    def test_changed_prefix_or_retained_table(self):
        for key in (*D.LEDGERS, 'all_named_additions', 'all_slots'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                edited = copy.deepcopy(self.current)
                edited[key][0] = {}
                D.encode(self.base, self.prior, edited)

    def test_no_privilege_or_schema_changes(self):
        for key in ('linked', 'fullGame', 'schema', 'new_key', 'old_namespace'):
            delta = self.encode()
            delta['changes'][key] = True
            with self.subTest(key=key), self.assertRaises(ValueError):
                D.restore(delta, self.read)

    def test_missing_or_altered_record(self):
        delta = self.encode()
        delta['changes']['new_normal_additions'][1]['layout']['fields'][0]['name'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'differs'):
            D.restore(delta, self.read)
        delta['changes']['new_normal_additions'].pop()
        with self.assertRaisesRegex(ValueError, 'size'):
            D.restore(delta, self.read)

    def test_nonconsecutive_ids_or_capacities(self):
        for key in ('type_capacity', 'method_capacity', 'field_capacity', 'old_field_capacity',
                    'old_runtime_rows', 'runtime_rows'):
            edited = copy.deepcopy(self.current)
            edited[key] += 1
            with self.subTest(key=key), self.assertRaises(ValueError):
                D.encode(self.base, self.prior, edited)
        self.current['new_normal_additions'][1]['methods'][1]['id'] += 1
        with self.assertRaisesRegex(ValueError, 'Nonconsecutive'):
            self.encode()

    def test_distinct_json_representation(self):
        # False == 0 and dictionaries with reordered keys compare equal in Python.
        changed = dict(self.current, linked=0)
        self.assertEqual(changed, self.current)
        with self.assertRaisesRegex(ValueError, 'differs'):
            D.encode(self.base, self.prior, changed)
        reordered = dict(reversed(self.current.items()))
        with self.assertRaisesRegex(ValueError, 'differs'):
            D.encode(self.base, self.prior, reordered)
