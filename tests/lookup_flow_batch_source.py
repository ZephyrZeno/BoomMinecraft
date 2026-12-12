"""Contracts for ordered MH batches and the linked raw signature packets."""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import copy
import importlib.util
import struct
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1]/'scripts'/(name+'.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load('lookup-flow-tables-source')
R = load('lookup-flow-runtime-source')
L = load('lookup-flow-linked-source')
E, M = T.E, T.M


class BatchTests(unittest.TestCase):
    def test_exact_capacity_and_overflow(self):
        limits = dict(installed_templates=4, installed_slots=32, slot_limit=48, template_limit=6)
        M.check_capacity(limits, 2, 8)
        for n, slots in ((0, 8), (2, 9), (3, 1), (2, 0), (True, 1), (2, 1.5)):
            with self.subTest(n=n, slots=slots), self.assertRaises(ValueError):
                M.check_capacity(limits, n, slots)

    def test_family_adapters_do_not_modify_the_other_readers(self):
        readers = {name: module.qualify for name, module in M.ROUTE.FAMILIES.items()}
        for name in ('long', 'spread', 'typed', 'long'):
            api = E.support(name)
            self.assertEqual(api.F.SCHEMA, M.ROUTE.FAMILIES[name].SCHEMA)
            self.assertIsNot(api.F.qualify, readers[name])
            self.assertIs(api.validate.__globals__['F'], api.F)
            self.assertTrue(callable(E.emitter(name)[0]))
        self.assertEqual(readers, {n: a.qualify for n, a in M.ROUTE.FAMILIES.items()})

    def test_array_identity_cannot_leak_between_groups(self):
        proof = dict(flow_family='spread', retained_array=dict(descriptor='[Ljava/lang/Object;',
                     runtime_type_id=200, component_type_id=100))
        source = dict(retained_array_source='array')
        value, = E.array_bindings(proof, source)
        self.assertEqual((value['runtime_type_id'], value['source_proof']), (200, 'array'))
        self.assertEqual(E.array_bindings(dict(flow_family='long'), {}), [])
        for other, refs in ((dict(proof, flow_family='typed'), {}), (dict(flow_family='long'), source)):
            with self.assertRaises(ValueError):
                E.array_bindings(other, refs)

    def test_reject_incomplete_assignment_before_rendering(self):
        for selected in ([], ['spread'], ['long', 'unknown']):
            with self.subTest(selected=selected), self.assertRaises(ValueError):
                T.append({}, dict(templates=[]), dict(source_families=selected, templates=[{}, {}]), [])

    def test_group_profile_and_definition_source_are_independent(self):
        def group(i, family):
            return dict(template_index=i, group=dict(template_index=i, family=family,
                        profile=R.FLOW.PROFILE, definition_source=str(i)), slots=[{R.FLOW.KEY: str(i)}])
        parts = [group(0, 'long'), group(1, 'spread')]
        ns = dict(definition_profile=R.FLOW.PROFILE, source_families=['long', 'spread'],
                  templates=[dict(index=i, definition_profile=R.FLOW.PROFILE, **{R.FLOW.KEY: str(i)})
                             for i in range(2)])
        with patch.object(R.BASE, 'partition', return_value=parts):
            self.assertEqual(R.partition(ns), parts)
            with self.assertRaises(ValueError):
                R.partition(dict(ns, source_families=['spread', 'long']))
            parts[1]['slots'][0][R.FLOW.KEY] = '0'
            with self.assertRaises(ValueError):
                R.partition(ns)


class PacketTests(unittest.TestCase):
    def setUp(self):
        self.data = bytearray(352)
        self.image = SimpleNamespace(base=4096, at=lambda a, n: self.data[a:a+n])
        self.symbols, self.refs, self.original = {}, {}, {}
        self.io = SimpleNamespace(read=self.refs.__getitem__, checked=lambda path: SimpleNamespace(
            read_bytes=lambda: bytes(43)))
        self.refs['table'] = dict(source_epoch=23, namespace_token=29, type_capacity=43, type_sort_table='sorts')
        ns = self.refs['ns'] = dict(parent='parent', type_capacity=43, templates=[], slots=[],
                                    source_families=['long', 'spread'])
        self.review = dict(verified=True, raw_MHSI=True, complete_BSGN=False, namespace='ns',
                           full_batch_type_domain=43, new_BSPC='table', all_original_CP_and_PC_occurrences_checked=True,
                           groups=[], requests=[])
        for i, family in enumerate(ns['source_families']):
            cid = 41+i
            name = 'local'+str(i)
            cls, code, support, src = ('class'+name, 'code'+name, 'support'+name, 'src'+name)
            slot = dict(type_id=cid, template_index=i)
            ns['slots'].append(slot)
            ns['templates'].append(dict(index=i))
            self.refs[name] = dict(parent='parent', definition_source=src, class_file=cls,
                                    templates=ns['templates'][:], slots=[slot])
            compiled = dict(definition=dict(runtime_type_id=cid), call_sites=[])
            self.refs[code] = dict(namespace=name, raw_Classfile=cls, slots=[compiled])
            self.refs[support] = dict(source=src, namespace=name, compiler_slots=code)
            declaration = dict(namespace=name, definition_source=src, ordinal=i, family=family, template_index=i,
                               Classfile=cls)
            group = dict(group=declaration, source_family=family, carrier=code, support=support, requests=[])
            self.review['groups'].append(group)
            for j, args in enumerate(([[9], [7]] if i == 0 else [[]])):
                index = 2*i+j
                cp, result = 9+j, 7 if index == 0 else 9
                label = 'thunk'+str(index)
                pcs = [dict(method_ordinal=0, PC=4+index, opcode=182)]
                site = dict(caller_type_id=cid, label=label, constant=cp, mode=2,
                            raw_parameter_type_ids=[4941, *args], user_argument_count=len(args),
                            user_parameter_type_ids=args, return_type_id=result, occurrences=pcs)
                compiled['call_sites'].append(site)
                request = dict(caller=cid, CP=cp, mode=2, complete_BSGN=False, request_ABI='MHSI64/1',
                               result=result, full_user_argument_ids=args, original_call_PCs=copy.deepcopy(pcs))
                group['requests'].append(request)
                self.review['requests'].append(request)
                thunk, packet, vector = index*8, 32+index*80, 304+index*4
                self.symbols[label] = thunk
                self.data[thunk:thunk+7] = b'\x4c\x8d\x05'+struct.pack('<i', packet-thunk-7)
                struct.pack_into('<8I4Q', self.data, packet, 0x4953484d, 1, 64, 2, len(args), result,
                                 cid, cp, self.image.base+vector if args else 0, 23, 29, 0)
                if args:
                    struct.pack_into('<I', self.data, vector, *args)
            self.original[family] = copy.deepcopy(group['requests'])

    def verify(self):
        def review(io, family, *args):
            return self.original[family], {}
        with patch.object(L, 'review_group', review):
            return L.verify(self.io, self.image, self.symbols, 'ns', self.review)

    def test_cp_is_local_to_the_caller(self):
        rows = self.verify()
        self.assertEqual([(r['caller'], r['CP']) for r in rows], [(41, 9), (41, 10), (42, 9)])
        self.assertEqual([r['vector_RVA'] for r in rows], [304, 308, None])

    def test_headers_addresses_and_vectors_are_read_from_linked_bytes(self):
        for offset in [0, 3, 8, 16, 304, 308]+[32+i*80+k for i in range(3) for k in range(0, 64, 4)]:
            with self.subTest(offset=offset):
                self.data[offset] ^= 1
                with self.assertRaises(ValueError):
                    self.verify()
                self.data[offset] ^= 1

    def test_source_pc_replacement_is_rejected(self):
        self.review['requests'][0]['original_call_PCs'][0]['PC'] += 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_cross_group_substitution_is_rejected(self):
        self.review['groups'][1]['carrier'] = self.review['groups'][0]['carrier']
        with self.assertRaises(ValueError):
            self.verify()

    def test_missing_second_caller_is_rejected(self):
        self.review['groups'].pop()
        self.review['requests'].pop()
        with self.assertRaises(ValueError):
            self.verify()

    def test_duplicate_instruction_record_is_rejected(self):
        sites = self.refs['codelocal0']['slots'][0]['call_sites']
        sites[1] = sites[0]
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
