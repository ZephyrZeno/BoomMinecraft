"""Inheriting an interface implementation must not turn a receiver override into a shared call."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import unittest


spec = spec_from_file_location(
    'linked_leaves', Path(__file__).resolve().parents[1] / 'scripts/original-interface-leaves-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class SharedReaders(unittest.TestCase):
    def setUp(self):
        self.plan = dict(tables={}, sites={}, execution_inferred=False)
        self.linked = dict(calls=[], execution_inferred=False)

        def add(tid, pc, targets):
            site = dict(label=f'invoke{tid}', caller_methods=[2], table=tid, opcode=185,
                        dispatch=dict(interface=True))
            self.plan['sites'][site['label']] = site
            rows = [dict(receiver=c, target=t, error=0) for c, t in enumerate(targets, 5)]
            self.plan['tables'][str(tid)] = dict(id=tid, interface=True, rows=rows)
            row = dict(caller=2, PC=pc, end_PC=pc+5, table=tid, label=site['label'], incoming=True,
                       outgoing=False, call_RVA=600+pc, adapter_RVA=300+tid)
            self.linked['calls'].append(row)
            return row

        root = add(7, 10, [11, 11, 11, 19])
        peer = add(8, 31, [12, 15, 12, 12])
        self.binding = dict(verified=True, linked_invoke=deepcopy(root), execution_inferred=False,
                            runtime_table=deepcopy(self.plan['tables']['7']))
        roots = [dict(UID=uid, ClassID=5) for uid in (11, 12)]
        witness = dict(method=12, receivers=[5, 7], call=deepcopy(peer))
        self.request = dict(verified=True, dispatch_rows_pruned=False, execution_inferred=False,
                            original_method_roots=roots, direct_method_ids=[11, 12], calls=[], leaf_paths=[witness])

    def bind(self):
        return M.bind(self.request, self.binding, self.plan, self.linked)

    def test_relocated_call_sites(self):
        self.linked['calls'][0]['call_RVA'] += 200
        self.linked['calls'][1]['adapter_RVA'] += 30
        result = self.bind()
        self.assertEqual(result['receivers'], [5, 6, 7])
        self.assertEqual(result['companions'][0]['receivers'], [5, 7])
        self.assertFalse(result['execution_inferred'])

    def test_lost_override(self):
        self.plan['tables']['8']['rows'][1]['target'] = 12
        self.assertRaises(ValueError, self.bind)

    def test_missing_shared_target(self):
        self.plan['tables']['8']['rows'][2]['target'] = 15
        self.assertRaises(ValueError, self.bind)

    def test_wrong_companion_call(self):
        self.linked['calls'][1]['end_PC'] += 2
        self.assertRaises(ValueError, self.bind)

    def test_duplicate_receiver(self):
        rows = self.plan['tables']['8']['rows']
        rows.append(deepcopy(rows[0]))
        self.assertRaises(ValueError, self.bind)

    def test_changed_original_table(self):
        self.binding['runtime_table']['rows'].pop()
        self.assertRaises(ValueError, self.bind)

    def test_missing_companion(self):
        self.request['leaf_paths'].clear()
        self.assertRaises(ValueError, self.bind)

    def test_wrong_declaring_class(self):
        self.request['original_method_roots'][1]['ClassID'] = 7
        self.assertRaises(ValueError, self.bind)

    def test_outgoing_call_in_leaf(self):
        self.request['calls'].append(dict(caller=12))
        self.assertRaises(ValueError, self.bind)

    def test_inferred_execution(self):
        self.linked['execution_inferred'] = True
        self.assertRaises(ValueError, self.bind)


class NullReturn(unittest.TestCase):
    def setUp(self):
        self.method = dict(UID=4, descriptor='()Ldemo/Entry;', access=1, original_handlers=[], max_stack=1,
                           max_locals=1, emitted_PCs=[0, 1], Code_hex='01b0',
                           Code_SHA256=sha256(bytes.fromhex('01b0')).hexdigest())
        self.assembly = ''.join(f'boom_m4_body_L{i}:\n    mov DWORD PTR [rsp+232], {i}\n' for i in (0, 1))
        self.start, self.helper = 400, 1200
        self.body = bytearray.fromhex('c78424e800000000000000 48c7c000000000 48898424c8000000 '
                                      'c78424e800000001000000 488b8424c8000000 eb0c 488b4c2430 e8')
        self.body += struct.pack('<i', self.helper - self.start - len(self.body) - 4)
        self.body += bytes.fromhex('33c0 4889842400010000')
        self.flags = 0x60000000

    def virtual_section(self, start, size):
        self.assertEqual((start, size), (self.start, len(self.body)))
        return dict(flags=self.flags)

    def at(self, start, size):
        return self.body[start-self.start:start-self.start+size]

    def verify(self):
        symbols = dict(boom_m4_body=self.start, boom_exception_materialize=self.helper)
        return M.null_return(self, symbols, {self.start: self.start + len(self.body)}, self.method, self.assembly)

    def test_null_return(self):
        result = self.verify()
        self.assertEqual(result['spill_RVA'], self.start + len(self.body) - 8)
        self.assertEqual(self.at(result['return_RVA'], 3), bytes.fromhex('488b84'))

    def test_nonzero_value(self):
        self.body[14] = 1
        self.assertRaises(ValueError, self.verify)

    def test_wrong_branch(self):
        self.body[self.body.index(bytes.fromhex('eb0c')) + 1] = 10
        self.assertRaises(ValueError, self.verify)

    def test_mismatched_throw_helper(self):
        self.helper += 1
        self.assertRaises(ValueError, self.verify)

    def test_wrong_spill(self):
        self.body[-4] = 8
        self.assertRaises(ValueError, self.verify)

    def test_missing_pc(self):
        self.method['emitted_PCs'].pop()
        self.assertRaises(ValueError, self.verify)

    def test_integer_return_type(self):
        self.method['descriptor'] = '()I'
        self.assertRaises(ValueError, self.verify)

    def test_changed_original_bytes(self):
        self.method['Code_hex'] = '03ac'
        self.assertRaises(ValueError, self.verify)

    def test_writable_section(self):
        self.flags |= 0x80000000
        self.assertRaises(ValueError, self.verify)
