"""Linked checks for static callbacks that share receiver tables across builds."""
from copy import deepcopy
import struct
import unittest

from original_static_lambda import Image, load


H = load('original-static-lambda-history')


def installed():
    image = Image()
    image.data.extend(bytes(512))
    plans = []
    # The first interface keeps its own table. Later batches share a second
    # interface table, and all three extend the same inherited method.
    for ids, sam, tid, before in [([20], 16, 1, 1), ([21], 25, 3, 1), ([22, 23], 25, 3, 2)]:
        edges = []
        for cid in ids:
            ctor = 40 + 3 * (cid - 20)
            edges.extend([(ctor, 7), (ctor + 1, ctor), (ctor + 2, 13)])
            image.symbols[f'boom_m{ctor + 2}'] = 200 + 10 * (cid - 20)
        tables = []
        for key, method, start in [(tid, sam, before), (2, 9, ids[0] - 19)]:
            rows = [dict(receiver=cid, target=42 + 3 * (cid - 20) if key == tid else 9)
                    for cid in ids]
            tables.append(dict(id=key, method=method, old_rows=start,
                               new_rows=start + len(ids), appended=rows))
        plans.append(dict(receivers=ids, edges=edges, interface=sam, tables=tables))

    for tid, pairs in [(1, [(20, 42)]), (2, [(cid, 9) for cid in range(20, 24)]),
                       (3, [(21, 45), (22, 48), (23, 51)])]:
        base = 640 + 128 * (tid - 1)
        image.symbols[f'boom_batch_vtable{tid}'] = base
        struct.pack_into('<4IQ', image.data, base, 0x56445350, 1, 1 + len(pairs), 0,
                         image.base + base + 40)
        for slot, (cid, target) in enumerate(pairs, 1):
            struct.pack_into('<IIQ', image.data, base + 40 + 16 * slot, cid, 0,
                             image.base + image.symbols[f'boom_m{target}'])
    return image, plans


def with_successor():
    image, plans = installed()
    # Give the shared table room for one more receiver.
    image.data.extend(bytes(512))
    base = 1088
    image.symbols['boom_batch_vtable3'] = base
    image.data[base:base + 104] = image.data[896:1000]
    struct.pack_into('<Q', image.data, base + 16, image.base + base + 40)
    struct.pack_into('<I', image.data, 768 + 8, 6)
    struct.pack_into('<IIQ', image.data, 768 + 40 + 5 * 16, 24, 0, image.base + image.symbols['boom_m9'])
    successor = dict(receivers=[24], interface=26, tables=[
        dict(id=2, method=9, old_rows=5, new_rows=6, appended=[dict(receiver=24, target=9)]),
        dict(id=4, method=26, old_rows=0, new_rows=1, appended=[dict(receiver=24, target=52)])])
    return image, plans, successor


class LinkedHistory(unittest.TestCase):
    def test_independently_verified_factory_extends_shared_object_table(self):
        image, plans, successor = with_successor()
        saved = deepcopy((plans, successor))
        rows = H.verify_rows(image, image.symbols, plans, successor=successor)
        self.assertEqual([len(group) for group in rows], [2, 2, 4])
        self.assertEqual((plans, successor), saved)
        for pos in (768 + 64, 768 + 120, 768 + 128):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                image, plans, successor = with_successor()
                image.data[pos] ^= 1
                H.verify_rows(image, image.symbols, plans, successor=successor)

    def test_intermediate_factory_preserves_earlier_and_later_object_rows(self):
        image, plans = installed()
        first, middle, last = plans
        # The middle interface was admitted independently. Its first row is
        # part of the existing prefix when the final static batch is linked.
        middle.pop('edges')
        saved = deepcopy(plans)
        rows = H.verify_rows(image, image.symbols, [first, last], interleaved=[middle])
        self.assertEqual(plans, saved)
        self.assertEqual([[r['receiver'] for r in group] for group in rows],
                         [[20, 20], [22, 23, 22, 23]])
        for pos in (768 + 64, 768 + 80, 768 + 96):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                image.data[pos] ^= 1
                H.verify_rows(image, image.symbols, [first, last], interleaved=[middle])
            image.data[pos] ^= 1

    def test_out_of_order_or_unused_intermediate_is_rejected(self):
        image, (first, middle, last) = installed()
        for extra in [[first], [last], [middle, middle], [dict(middle, receivers=[])]]:
            with self.subTest(receivers=[p['receivers'] for p in extra]), self.assertRaises(ValueError):
                H.verify_rows(image, image.symbols, [first, last], interleaved=extra)

    def test_retained_factory_rechecks_its_own_interface_and_following_object_rows(self):
        image, plans = installed()
        saved = deepcopy(plans)
        rows = H.retained_rows(image, image.symbols, plans[0], plans[1:])
        self.assertEqual(plans, saved)
        self.assertEqual([(r['table'], r['receiver']) for r in rows], [(1, 20), (2, 20)])
        for pos in (640 + 64, 768 + 64, 768 + 80, 768 + 112):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                image.data[pos] ^= 1
                H.retained_rows(image, image.symbols, plans[0], plans[1:])
            image.data[pos] ^= 1
        for following in [[], plans[2:], plans[1:][::-1]]:
            with self.subTest(count=len(following)), self.assertRaises(ValueError):
                H.retained_rows(image, image.symbols, plans[0], following)

    def test_invalid_successor_rows(self):
        for change in [dict(old_rows=4), dict(new_rows=7), dict(method=25),
                       dict(appended=[dict(receiver=24, target=51)]),
                       dict(appended=[dict(receiver=23, target=9)])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                image, plans, successor = with_successor()
                successor['tables'][0].update(change)
                H.verify_rows(image, image.symbols, plans, successor=successor)
        for change in [dict(receivers=[23]), dict(interface=9), dict(receivers=[24, 24])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                image, plans, successor = with_successor()
                successor.update(change)
                H.verify_rows(image, image.symbols, plans, successor=successor)
        with self.assertRaises(ValueError):
            image, plans, successor = with_successor()
            successor['tables'].append(successor['tables'][0])
            H.verify_rows(image, image.symbols, plans, successor=successor)

    def test_one_batch_still_checks_calls_and_unwind_frames(self):
        image = Image()
        batches = [(image.plan, image.materialized)]
        self.assertEqual(H.verify(image, image.symbols, batches), [image.check()])
        image.data[41] ^= 1
        with self.assertRaises(ValueError):
            H.verify(image, image.symbols, batches)

    def test_distinct_interfaces_and_shared_tables(self):
        image, plans = installed()
        saved = deepcopy(plans)
        groups = H.verify_rows(image, image.symbols, iter(plans))
        self.assertEqual(plans, saved)
        self.assertEqual([[r['receiver'] for r in group] for group in groups],
                         [[20, 20], [21, 21], [22, 23, 22, 23]])
        self.assertEqual([r['target_RVA'] for r in groups[-1]], [220, 230, 370, 370])

    def test_earlier_and_later_rows_remain_exact(self):
        for pos in (640 + 56, 768 + 64, 768 + 104, 896 + 8, 896 + 64, 896 + 96):
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                image, plans = installed()
                image.data[pos] ^= 1
                H.verify_rows(image, image.symbols, plans)

    def test_missing_or_repeated_batches(self):
        image, plans = installed()
        for invalid in [[], plans[::-1], plans + plans, plans[::2]]:
            with self.subTest(count=len(invalid)), self.assertRaises(ValueError):
                H.verify_rows(image, image.symbols, invalid)

    def test_discontinuous_history_or_changed_method(self):
        for delta in (-1, 1, 0):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                image, plans = installed()
                table = plans[2]['tables'][0]
                table['old_rows'] += delta
                table['new_rows'] += delta
                if not delta:
                    plans[2]['interface'] = table['method'] = 99
                H.verify_rows(image, image.symbols, plans)

    def test_swapped_bridges_or_inherited_overrides(self):
        for index in (0, 1):
            with self.subTest(index=index), self.assertRaises(ValueError):
                image, plans = installed()
                row = plans[2]['tables'][index]['appended'][0]
                row['target'] = 51
                # Even a matching edit of the linked pointer cannot change the source edges.
                pos = 896 + 40 + 2 * 16 if index == 0 else 768 + 40 + 3 * 16
                struct.pack_into('<Q', image.data, pos + 8, image.base + image.symbols['boom_m51'])
                H.verify_rows(image, image.symbols, plans)

    def test_missing_interface_duplicate_table_or_method(self):
        for variant in range(3):
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                image, plans = installed()
                if variant == 0:
                    plans[0]['tables'].pop(0)
                elif variant == 1:
                    plans[0]['tables'].append(plans[0]['tables'][0])
                else:
                    plans[1]['edges'][0] = plans[0]['edges'][0]
                H.verify_rows(image, image.symbols, plans)

    def test_distinct_names_cannot_alias_identical_tables(self):
        image = Image()
        image.symbols['boom_batch_vtable3'] = image.symbols['boom_batch_vtable2']
        with self.assertRaisesRegex(ValueError, 'Overlapping'):
            H.verify_rows(image, image.symbols, [image.plan])


if __name__ == '__main__':
    unittest.main()
