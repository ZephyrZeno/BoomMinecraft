"""A named append must carry both retained static invocation formats."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest

import derived_signature_rebase_source as rebase
import method_handle_link_static_source as sites


path = Path(__file__).resolve().parents[1] / 'scripts' / 'named-static-signature-rebase.py'
spec = importlib.util.spec_from_file_location('test_named_static', path)
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)


def fixture(kind):
    is_long = kind == A.KINDS[0]
    result = 'J' if is_long else 'Ljava/lang/Object;'
    f = sites.fixture('(Ljava/lang/Object;ILjava/lang/invoke/MemberName;)' + result)
    api = A.LONG if is_long else A.REVIEW.K
    model = api.project_site(f.caller, f.raw_class, f.method_handle, f.raw_handle, f.constant,
                             f.opcode, f.selected, f.bspc, bytes(f.sorts), ir_api=sites.OLD.IR,
                             frame_api=sites.OLD.FRAME, split_descriptor=sites.OLD.split_descriptor,
                             resolve_type=lambda loader, descriptor: f.ids[descriptor],
                             canonicalize=f.packet, sigpoly_api=sites.OLD.API)
    site = dict(key_symbol='retained', key_model=model)
    source = rebase.declarations({'retained': api.validate_model(model)})

    def pool(sorts):
        digest = dict(size=len(sorts), sha256=hashlib.sha256(sorts).hexdigest())
        return dict(f.bspc, type_capacity=len(sorts), schema='BSPC128_original_type_sorts_v1',
                    maximum_parameter_slots=255, type_sort_table=dict(digest=digest)), sorts

    table = bytes(f.sorts)
    return (dict(slots=[dict(call_sites=[site])]), source, *pool(table), *pool(table + b'\1'))


class StaticSignatures(unittest.TestCase):
    def test_both_carriers_round_trip(self):
        for kind in A.KINDS:
            with self.subTest(kind=kind):
                args = fixture(kind)
                before = copy.deepcopy(args)
                text, carrier, _ = A.project(kind, *args, rebase.record)
                self.assertEqual(before, args)
                item = carrier['slots'][0]['call_sites'][0]['key_model']
                self.assertEqual(item['type_capacity'], 33)
                block = A.REBASE._blocks(text)['retained'][0]
                self.assertEqual(block.hex(), item['canonical_BSGN_hex'])
                self.assertNotEqual(block, A.REBASE._blocks(args[1])['retained'][0])

    def test_duplicate_key_rejected(self):
        args = fixture(A.KINDS[1])
        args[0]['slots'] *= 2
        with self.assertRaises(ValueError):
            A.project(A.KINDS[1], *args, rebase.record)

    def test_canonicalizer_must_use_new_capacity(self):
        args = fixture(A.KINDS[0])

        def stale(model, sorts, tag, params, result):
            return rebase.record(args[2], args[3], tag, params, result)

        with self.assertRaises(ValueError):
            A.project(A.KINDS[0], *args, stale)

    def test_link_selection_requires_exact_pair(self):
        proofs, units = {}, []
        for i, kind in enumerate(A.KINDS):
            plan = dict(role=kind, assembly=dict(digest=i), replaced_object=f'old{i}')
            proofs[kind] = dict(verified=True, namespace='expanded', units=[plan])
            units.append(dict(role=kind, assembly=dict(digest=i), complete_COFF_equal=True,
                              previous=f'old{i}', object=f'new{i}'))
        objects = ['new0', 'new1']
        self.assertEqual(A.verify_selection(proofs, 'expanded', units, objects), list(A.KINDS))
        for bad in (objects + ['old0'], objects[:1], objects + ['new1']):
            with self.assertRaises(ValueError):
                A.verify_selection(proofs, 'expanded', units, bad)
        with self.assertRaises(ValueError):
            A.verify_selection(proofs, 'prior', units, objects)
        with self.assertRaises(ValueError):
            A.verify_selection(proofs, 'expanded', units[:1], objects)
        units[1]['assembly']['digest'] = 0
        with self.assertRaises(ValueError):
            A.verify_selection(proofs, 'expanded', units, objects)
