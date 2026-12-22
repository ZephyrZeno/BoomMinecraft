"""Source and machine checks for chained reference calls followed by a static adapter."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'chain', Path(__file__).resolve().parents[1] / 'scripts/original-reference-chain-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class ReferenceChain(unittest.TestCase):
    def setUp(self):
        self.method = dict(UID=7, Class=6, Class_SHA256='a' * 64, descriptor='()LResult;', access=1,
                           max_stack=1, max_locals=1, emitted_PCs=[0, 1, 4, 9, 14, 17],
                           bindings=[], deferred_types=[], original_handlers=[])
        self.code('2ab60005 b900060100 b900070100 b80008 b0')
        self.sites, self.calls = {}, []
        for pc, end, owner, desc, index in ((1, 4, 'View', '()LMap;', 5),
                                             (4, 9, 'Map', '()LSet;', 6),
                                             (9, 14, 'Set', '()LIter;', 7)):
            itf = pc != 1
            op = 185 if itf else 182
            label = f'boom_batch_call_6_{index}_{op}'
            common = dict(label=label, opcode=op, constant=index)
            site = dict(common, caller_class=6, resolved_method=index + 60, descriptor=desc,
                        dispatch=dict(interface=itf))
            self.sites[label] = dict(site, diagnostic=None, caller_methods=[7, 21], class_sha256='a' * 64)
            self.method['bindings'].append(copy.deepcopy(dict(site, caller_method=7, kind='virtual_dispatch')))
            self.calls.append(dict(common, caller=7, PC=pc, end_PC=end,
                                   kind='interface-dispatch' if itf else 'virtual-dispatch',
                                   member=dict(owner=owner, descriptor=desc, interface=itf)))
        self.calls[0]['target'] = 65
        self.adapter = dict(UID=11, Class=17, access=8, name='wrap', descriptor='(LIter;)LResult;')
        self.calls.append(dict(caller=7, PC=14, end_PC=17, opcode=184, constant=8, defining_class=17,
                               label='boom_m11', target=11, kind='original-code',
                               member=dict(owner='Views', name='wrap', descriptor='(LIter;)LResult;', interface=False)))

    def code(self, text):
        raw = bytes.fromhex(text)
        self.method.update(Code_hex=raw.hex(), Code_SHA256=hashlib.sha256(raw).hexdigest())

    def qualify(self):
        return M.qualify(self.method, self.calls, self.sites, self.adapter)

    def test_reference_type_can_change_at_adapter(self):
        self.assertEqual([step['PC'] for step in self.qualify()], [1, 4, 9, 14])

    def test_getter_target(self):
        self.calls[0]['target'] += 1
        self.assertRaises(ValueError, self.qualify)

    def test_discontinuous_receiver(self):
        self.calls[2]['member']['owner'] = 'Map'
        self.assertRaises(ValueError, self.qualify)

    def test_interface_count(self):
        self.code('2ab60005 b900060100 b900070200 b80008 b0')
        self.assertRaises(ValueError, self.qualify)

    def test_reused_site_missing_caller(self):
        self.sites[self.calls[0]['label']]['caller_methods'] = [21]
        self.assertRaises(ValueError, self.qualify)

    def test_dispatch_binding(self):
        self.method['bindings'][1]['dispatch']['interface'] = False
        self.assertRaises(ValueError, self.qualify)

    def test_wrong_static_class(self):
        self.adapter['Class'] += 1
        self.assertRaises(ValueError, self.qualify)

    def test_wrong_static_input(self):
        self.calls[-1]['member']['descriptor'] = self.adapter['descriptor'] = '(LMap;)LResult;'
        self.assertRaises(ValueError, self.qualify)

    def test_nonstatic_adapter(self):
        self.adapter['access'] = 1
        self.assertRaises(ValueError, self.qualify)

    def test_reference_return_required(self):
        self.code('2ab60005 b900060100 b900070100 b80008 ac')
        self.assertRaises(ValueError, self.qualify)

    def test_stale_source(self):
        self.method['Code_SHA256'] = '0' * 64
        self.assertRaises(ValueError, self.qualify)

    def test_reordered_calls(self):
        self.calls[1:3] = reversed(self.calls[1:3])
        self.assertRaises(ValueError, self.qualify)


class ReferenceMachine(unittest.TestCase):
    def setUp(self):
        # One virtual dispatch, one interface dispatch and a static call.
        hx = bytes.fromhex
        word = struct.Struct('<I').pack
        trace = hx('c78424 e8000000')
        store = hx('48898424 c8000000')
        body = bytearray(hx('488b9424 08010000 488b02 48898424 c0000000') + trace + word(0))
        self.start = 4096
        self.steps = []
        self.spans = {0: (1, len(body), len(body) + 16)}
        body += hx('488b8424 c0000000') + store
        jumps = []
        for pc, end in ((1, 4), (4, 9), (9, 12)):
            body += trace + word(pc)
            lo = len(body)
            if pc != 9:
                stamp = hx('41c74204') + word(pc) + hx('41c74208') + word(7)
                body += hx('4c8b542430') + stamp + hx('4883bc24 c8000000 00 7521')
                body += hx('4c8b542430 41c702 04000000') + stamp + b'\xe9'
                jumps.append(len(body))
                body += word(0)
            body += hx('488b8424 c8000000 4889442440 488b4c2430 488d542440')
            self.steps.append(dict(PC=pc, end_PC=end, call_RVA=self.start + len(body)))
            body += hx('e8 00000000 4c8b542430 41833a00')
            if pc == 9:
                body += b'\x75\x1d'
            else:
                body += b'\x0f\x85'
                jumps.append(len(body))
                body += word(0)
            body += store
            self.spans[pc] = end, lo, len(body)
        body += trace + word(12) + hx('488b8424 c8000000 eb0c')
        self.throw = len(body)
        for pos in jumps:
            body[pos:pos+4] = word(self.throw - pos - 4)
        body += hx('488b4c2430 e8') + word(50) + hx('33c0 48898424 00010000')
        self.materialize = self.start + self.throw + 60
        self.body = body

    def flow(self):
        return M._flow(self.body, self.start, 7, self.spans, self.steps, self.materialize)

    def test_both_branch_widths(self):
        self.assertEqual(self.flow(), dict(exception_branches=5, throw_RVA=self.start+self.throw,
                                          spill_RVA=self.start+self.throw+12))

    def test_wrong_forwarded_reference(self):
        self.body[self.spans[9][1]+4] ^= 8
        self.assertRaises(ValueError, self.flow)

    def test_wrong_stamp(self):
        self.body[self.spans[4][1]+9] ^= 1
        self.assertRaises(ValueError, self.flow)

    def test_wrong_near_throw_target(self):
        self.body[self.steps[0]['call_RVA']-self.start+16] ^= 1
        self.assertRaises(ValueError, self.flow)

    def test_wrong_short_throw_target(self):
        self.body[self.steps[-1]['call_RVA']-self.start+15] ^= 1
        self.assertRaises(ValueError, self.flow)

    def test_wrong_materializer(self):
        self.materialize += 1
        self.assertRaises(ValueError, self.flow)

    def test_wrong_spill(self):
        self.body[-3] ^= 1
        self.assertRaises(ValueError, self.flow)

    def test_truncated_branch(self):
        self.assertRaises(ValueError, M._branch, b'\x0f\x85\x01', 0, True)
