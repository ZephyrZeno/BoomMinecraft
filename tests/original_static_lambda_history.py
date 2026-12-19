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


class LinkedHistory(unittest.TestCase):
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
