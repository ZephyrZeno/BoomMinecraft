"""Exercise bound factory admission on original classfiles and fixture assembly receipts."""
from copy import deepcopy
from hashlib import sha256
import unittest
from unittest.mock import patch

import original_entry_package_lambda as fixture


M = fixture.load('bound_factory_admission', fixture.ROOT / 'scripts/original-bound-factory-install.py')


class BoundFactory(unittest.TestCase):
    def setUp(self):
        self.fx = fx = fixture.PackageEntry()
        self.addCleanup(fx.doCleanups)
        fx.bound_factory()
        self.owner = dict(fx.bank, assembly_sha256=sha256(fx.text.encode()).hexdigest())
        route = M.ENTRY.prepare_bound(fx.sources, fx.selection, fx.runs, self.owner, fx.text, fx.read)
        self.request = route['request']
        plan = route['stop']['contract']
        self.blob = M.RUNTIME.F.generated_class(plan)
        self.record = dict(type_id=501, class_id=501, contract=plan,
                           layout=dict(fields=[dict(id=987, reference=True, descriptor=plan['captures'][0])]),
                           methods=[dict(id=900, name='<init>', descriptor='(Lfixture/Base;)V'),
                                    dict(id=901, name='$capture', descriptor=plan['factory_descriptor']),
                                    dict(id=902, name=plan['sam_name'], descriptor=plan['sam_descriptor'])])
        self.dispatch = M.RUNTIME.dispatch(fx.sources, plan, fx.selection, set(fx.functions), fx.read)
        label = self.dispatch['names']['label']
        self.rendered = dict(code='code', failure_storage='storage', bindings={fx.label: label},
                             dispatches={label: self.dispatch})
        self.traces = [f'boom_trace_method{i}' for i in range(900, 903)]
        root = 'boom_lambda_failure_root501'
        exports = [f'boom_m{i}{suffix}' for i in range(900, 903) for suffix in ('', '_body')]
        exports += [fx.label, 'boom_t501', 'boom_class501', 'boom_layout501',
                    'boom_batch_field_record987', 'boom_field_map987']
        self.units, self.symbols = [], {}

        def unit(text, definitions, imports):
            path = fx.sources.root / f'{len(self.units)}.asm'
            path.write_bytes(text.encode('ascii'))
            obj = len(self.units) * 2
            self.symbols[obj] = self.symbols[obj + 1] = (set(definitions), set(imports))
            self.units.append(dict(assembly=path, projected_sha256=sha256(path.read_bytes()).hexdigest(),
                                   exports=definitions, imports=imports, object=obj, canonical_object=obj + 1,
                                   complete_COFF_equal=True))

        unit('code', exports, [*self.traces, root, label, 'boom_field_address'])
        unit('storage', [root, 'roots'], [])
        unit(self.dispatch['assembly'], [label, self.dispatch['names']['table']],
             ['boom_batch_virtual_invoke', 'boom_m' + str(fx.target), 'boom_t' + str(fx.sources.target['id'])])

    def install(self):
        fx = self.fx
        with patch.object(M.RUNTIME, 'render_batch', return_value=self.rendered):
            return M.project(fx.sources, fx.selection, fx.runs, self.owner, fx.text, self.request,
                             self.record, self.blob, self.units, self.traces, fx.read,
                             prefix={}, prior={}, failure_symbol='roots', checked=lambda p: p,
                             symbols=self.symbols.__getitem__)

    def test_only_stopped_factory_is_retired(self):
        fx = self.fx
        fx.selection['unprovided_diagnostic_symbols'].append('other')
        before = deepcopy(fx.selection)
        selected, text, inverse = self.install()
        self.assertEqual(fx.selection, before)
        self.assertEqual(selected, dict(before, unprovided_diagnostic_symbols=['other']))
        self.assertEqual(M.RETIRE.restore(text, inverse), fx.text)
        self.assertEqual([r['symbol'] for r in inverse['retired']], [fx.label])

    def test_missing_capture_metadata(self):
        self.units[0]['exports'].remove('boom_field_map987')
        self.assertRaises(ValueError, self.install)

    def test_wrong_capture_type(self):
        self.record['layout']['fields'][0]['descriptor'] = 'Ljava/lang/Object;'
        self.assertRaises(ValueError, self.install)

    def test_no_direct_call_to_retained_implementation(self):
        self.units[0]['imports'].append('boom_m' + str(self.fx.target))
        self.assertRaises(ValueError, self.install)

    def test_missing_virtual_target(self):
        self.units[-1]['imports'].remove('boom_m' + str(self.fx.target))
        self.assertRaises(ValueError, self.install)

    def test_missing_trace(self):
        self.traces.pop()
        self.assertRaises(ValueError, self.install)

    def test_changed_canonical_object_symbols(self):
        self.symbols[self.units[2]['canonical_object']] = (set(), set())
        self.assertRaises(ValueError, self.install)

    def test_changed_generated_class(self):
        self.blob += b'\0'
        self.assertRaises(ValueError, self.install)

    def test_wrong_dispatch_projection(self):
        self.dispatch['table']['rows'].clear()
        self.assertRaises(ValueError, self.install)

    def test_stale_diagnostic_source(self):
        self.fx.text += '\n'
        self.assertRaises(ValueError, self.install)

    def test_changed_receiver_code(self):
        self.units[0]['assembly'].write_bytes(b'changed')
        self.assertRaises(ValueError, self.install)


class UnboundFactory(unittest.TestCase):
    def setUp(self):
        self.fx = fixture.PackageEntry()
        self.addCleanup(self.fx.doCleanups)
        self.configure()

    def configure(self, *, peers=False):
        fx = self.fx
        if peers:
            _, other = fx.configure_pair()
            fx.text += other
        else:
            fx.configure(factory_access=0x100a, target_access=4, override=True)
        fx.selection.update(selected_function_sha256={}, requested_method_roots=[], exports=[])
        fx.selection['unprovided_diagnostic_symbols'].append('retained')
        self.owner = dict(fx.bank, assembly_sha256=sha256(fx.text.encode()).hexdigest())
        self.cache = patch.object(M.ENTRY.LAMBDA.Q.V.I, '_cache', return_value={})
        with self.cache:
            route = M.ENTRY.prepare(fx.sources, fx.selection, fx.runs, self.owner, fx.text, fx.read)
        self.request = route['request']
        symbols = [f"boom_m{r['method_id']}{suffix}" for r in self.request['compiler_requests']
                   for suffix in ('', '_body')]
        self.packed = dict(exports=symbols, procedure_hashes={s: fx.functions[s] for s in symbols})
        plans = [r['contract'] for r in route['stop']['factories']]
        self.records, self.blobs, self.traces = [], {}, []
        exports, roots = [], []
        for i, plan in enumerate(plans):
            cid, uid = 501 + i, 900 + 3 * i
            methods = [dict(id=uid, name='<init>', descriptor='()V'),
                       dict(id=uid + 1, name='$capture', descriptor=plan['factory_descriptor']),
                       dict(id=uid + 2, name=plan['sam_name'], descriptor=plan['sam_descriptor'])]
            self.records.append(dict(type_id=cid, class_id=cid, contract=plan, layout=dict(fields=[]),
                                     methods=methods))
            self.blobs[cid] = M.RUNTIME.F.generated_class(plan)
            exports.extend(f"boom_m{m['id']}{suffix}" for m in methods for suffix in ('', '_body'))
            exports.extend([plan['binding_label'], f'boom_t{cid}', f'boom_class{cid}', f'boom_layout{cid}'])
            roots.append(f'boom_lambda_failure_root{cid}')
            self.traces.extend(f"boom_trace_method{m['id']}" for m in methods)
        selected = dict(fx.selection, selected_methods=fx.methods, selected_function_sha256=fx.functions)
        self.dispatch = M.RUNTIME.dispatch(fx.sources, plans[0], selected, set(fx.functions), fx.read)
        label = self.dispatch['names']['label']
        self.rendered = dict(code='code', failure_storage='storage', dispatches={label: self.dispatch},
                             bindings={p['binding_label']: label for p in plans})
        self.units, self.symbols = [], {}
        for text, definitions, imports in [
                ('code', exports, [*self.traces, *roots, label]),
                ('storage', [*roots, 'roots'], []),
                (self.dispatch['assembly'], [label, self.dispatch['names']['table']],
                 ['boom_batch_virtual_invoke', 'boom_t' + str(fx.sources.target['id']),
                  *(f"boom_m{r['method_id']}" for r in self.request['compiler_requests'])])]:
            path = fx.sources.root / f'{len(self.units)}.asm'
            path.write_bytes(text.encode('ascii'))
            obj = len(self.units) * 2
            self.symbols[obj] = self.symbols[obj + 1] = (set(definitions), set(imports))
            self.units.append(dict(assembly=path, projected_sha256=sha256(path.read_bytes()).hexdigest(),
                                   exports=definitions, imports=imports, object=obj, canonical_object=obj + 1,
                                   complete_COFF_equal=True))

    def install(self):
        fx = self.fx
        with self.cache, patch.object(M.RUNTIME, 'render_batch', return_value=self.rendered):
            return M.project_unbound(fx.sources, fx.selection, fx.runs, self.owner, fx.text,
                                     self.request, self.packed, self.records, self.blobs, self.units,
                                     self.traces, fx.read, prefix={}, prior={}, failure_symbol='roots',
                                     checked=lambda p: p, symbols=self.symbols.__getitem__)

    def test_unbound_helper_installs_whole_receiver_set(self):
        original = deepcopy(self.fx.selection)
        updated, text, inverse = self.install()
        self.assertEqual(self.fx.selection, original)
        self.assertEqual(updated['unprovided_diagnostic_symbols'], ['retained'])
        self.assertEqual([r['method'] for r in updated['requested_method_roots']],
                         [self.fx.target, self.fx.child['method_ids'][0]])
        self.assertEqual(M.RETIRE.restore(text, inverse), self.fx.text)

    def test_unbound_peers_share_one_table_and_implementation(self):
        self.configure(peers=True)
        updated, text, inverse = self.install()
        self.assertEqual(updated['exports'], [f'boom_m{self.fx.target}'])
        self.assertEqual([r['row'] for r in inverse['retired']], [55, 56])
        self.assertEqual(M.RETIRE.restore(text, inverse), self.fx.text)

    def test_unbound_missing_peer(self):
        self.configure(peers=True)
        self.records.pop()
        self.assertRaises(ValueError, self.install)

    def test_unbound_rejects_incomplete_method_pack(self):
        self.packed['procedure_hashes'].popitem()
        self.assertRaises(ValueError, self.install)

    def test_unbound_rejects_changed_projection(self):
        self.dispatch['table']['rows'].pop()
        self.assertRaises(ValueError, self.install)

    def test_unbound_rejects_direct_receiver_call(self):
        self.units[0]['imports'].append(f'boom_m{self.fx.target}')
        self.assertRaises(ValueError, self.install)

    def test_unbound_rejects_unexpected_capture_load(self):
        self.units[0]['imports'].append('boom_field_address')
        self.assertRaises(ValueError, self.install)

    def test_unbound_rejects_same_object_twice(self):
        self.units[2]['canonical_object'] = self.units[2]['object']
        self.assertRaises(ValueError, self.install)
