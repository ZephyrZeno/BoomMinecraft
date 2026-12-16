"""Use synthetic class files and a relocated image to check the JNA disposer."""
import importlib.util
from pathlib import Path
import unittest

import jna_memory_source as fixtures
from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'jna-memory-disposer-linked.py'
spec = importlib.util.spec_from_file_location('test_disposer_links', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class MemoryFree(unittest.TestCase):
    def setUp(self):
        self.case = fixtures.Relocations()
        self.case.setUp()

    def verify(self):
        c = self.case
        return M.verify_free(c.image, c.symbols, c.mat, c.proof)

    def test_free_reaches_native_owner(self):
        result = self.verify()
        self.assertEqual(result['method'], 31)
        self.assertLess(result['trace'], result['invoke'])
        self.assertLess(result['owner'], result['submit'])

    def test_other_memory_selector(self):
        self.case.image.data[self.case.symbols['boom_m31_native'] + 9] = 3
        self.assertRaises(ValueError, self.verify)

    def test_stale_trace_or_memory_symbols(self):
        c = self.case
        for symbol in ('boom_trace_method31', M.F.OWNER, M.F.MEMORY, M.F.J.MODULE):
            with self.subTest(symbol=symbol):
                c.symbols[symbol] += 8
                self.assertRaises(ValueError, self.verify)
                c.symbols[symbol] -= 8

    def test_missing_frame(self):
        self.case.mat['runtime_functions'].pop(0)
        self.assertRaises(ValueError, self.verify)


class File(ClassFile):
    def code(self, method):
        row = super().code(method)
        if row is not None:
            row['handlers'] = []
        return row


class Cleanup(unittest.TestCase):
    def setUp(self):
        self.binding = fixtures.sample()
        cleanup = 'b80002 09 b80003 b900040200 57 '
        run = File('com/sun/jna/Memory$MemoryDisposer', 5, [
            (50, 'run', '()V', 33, '09 b80001 ' + cleanup * 2 + 'b1')])
        memory = File('com/sun/jna/Memory', 6, [
            (52, 'free', '(J)V', 12, '1e b80005 b1'),
            (53, 'access$000', '()Ljava/util/Map;', 4104, '01 b0')])
        native = File('com/sun/jna/Native', 7, [(31, 'free', '(J)V', 265, None)])
        boxed = File('java/lang/Long', 8, [(54, 'valueOf', '(J)Ljava/lang/Long;', 9, '01 b0')])
        mapping = File('java/util/Map', 9, [(55, 'remove', '(Ljava/lang/Object;)Ljava/lang/Object;',
                                           1025, None)])
        mapping.access = mapping.cls['access'] = 0x601
        self.files = {f.name: f for f in (run, memory, native, boxed, mapping)}
        self.classes = {f.cls['id']: f.cls for f in self.files.values()}
        for src, cp, dest, slot in ((run, 1, memory, 0), (run, 2, memory, 1), (run, 3, boxed, 0),
                                    (run, 4, mapping, 0), (memory, 5, native, 0)):
            method = dest.methods[slot]
            src.refs[cp] = dict(owner=dest.name, name=method['name'], descriptor=method['descriptor'],
                                interface=dest is mapping)
        self.binding['callers'][1]['invocation'][0] = list(M.BATCH.IR.stream(memory.bodies[0]))[1]
        self.previous = dict(dispatch_rows_pruned=False, selected_methods={'54': boxed.selection(0)})
        first, _, _ = M.BATCH._method(self, run.cls, 0, self.previous['selected_methods'])
        self.batch = dict(M.BATCH.discover_roots(self, self.previous, [first]), dispatch_rows_pruned=False)
        self.selected = dict(dispatch_rows_pruned=False, selected_methods=dict(self.previous['selected_methods']),
                             selected_dispatch_sites={})
        self.methods = []
        for src, slot in ((run, 0), (memory, 0), (memory, 1)):
            uid = src.cls['method_ids'][slot]
            selected = self.selected['selected_methods'][str(uid)] = src.selection(slot)
            code = src.bodies[slot]
            self.methods.append(dict(UID=uid, Class=src.cls['id'], Class_SHA256=src.cls['origin']['sha256'],
                                     Code_hex=code.hex(), Code_SHA256=selected['code_sha256'],
                                     emitted_PCs=[op['pc'] for op in M.BATCH.IR.stream(code)],
                                     original_handlers=[], bindings=[]))
        label = 'boom_batch_call_5_4_185'
        site = dict(label=label, caller_class=5, constant=4, opcode=185, resolved_method=55,
                    descriptor=run.refs[4]['descriptor'], dispatch={'interface': True})
        self.methods[0]['bindings'] = [dict(site, kind='virtual_dispatch', caller_method=50)] * 2
        self.selected['selected_dispatch_sites'][label] = dict(
            site, caller_methods=[50], table=12, class_sha256=run.cls['origin']['sha256'], diagnostic=None)

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def raw(self, cls):
        return self.files[cls['name']]

    def qualify(self):
        return M.qualify(self, self.previous, self.selected, self.batch, self.methods, self.binding)

    def test_both_map_calls_and_native_free(self):
        rows = self.qualify()['calls']
        self.assertEqual([r.get('target') for r in rows], [52, 53, 54, None, 53, 54, None, 31])
        self.assertEqual(rows[3]['label'], rows[6]['label'])
        self.assertNotEqual(rows[3]['PC'], rows[6]['PC'])

    def test_disposer_must_be_synchronized(self):
        self.batch['original_method_roots'][0]['access'] = 1
        self.assertRaises(ValueError, self.qualify)

    def test_release_caller_identity(self):
        self.binding['callers'][1]['invocation'][0]['pc'] += 1
        self.assertRaises(ValueError, self.qualify)

    def test_only_one_remove(self):
        del self.batch['calls'][6]
        self.assertRaises(ValueError, self.qualify)

    def test_distinct_target_for_second_cleanup(self):
        self.batch['calls'][5]['target'] = 53
        self.assertRaises(ValueError, self.qualify)
