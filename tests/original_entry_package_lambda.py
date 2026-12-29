"""Exercise virtual factories using a real classfile and synthetic entry reports."""
from copy import deepcopy
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from normal_lambda_package_runtime import build_hierarchy
from normal_lambda_package_instance_source import FixtureSources, ROOT, load

M = load('package_entry', ROOT / 'scripts/original-entry-package-lambda.py')
AUTO = load('package_entry_auto', ROOT / 'scripts/original-entry-auto-batch.py')


class PackageEntry(unittest.TestCase):
    def setUp(self):
        self.configure(host_name='fixture/Base', shared=True)

    def configure(self, *, override=False, **kwargs):
        tmp = tempfile.TemporaryDirectory(dir=ROOT / '.boom', prefix='package-entry-test-')
        self.addCleanup(tmp.cleanup)
        self.sources = src = FixtureSources(Path(tmp.name), **kwargs)
        self.blobs, self.child, self.methods, self.functions = build_hierarchy(src, override=override)
        host = src.host
        self.target = src.target['method_ids'][0]
        self.caller = host['method_ids'][-1]
        self.peer = host['method_ids'][-2] if len(host['method_ids']) > 1 else None
        self.label = f"boom_batch_call_{host['id']}_{src.constant}_186"
        self.bank = dict(role='remaining-original-diagnostics')
        self.text = (f"boom_diagnostic_row55 DWORD 55,3,{host['id']},{self.caller},{src.constant},186\n"
                     f" QWORD OFFSET boom_diagnostic_label55,OFFSET boom_diagnostic_source55,0\n"
                     f"PUBLIC {self.label}\n{self.label} PROC\n lea rdx,boom_diagnostic_row55\n"
                     f" lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{self.label} ENDP\n")
        selected = {}
        for row in M.SHARED.occurrences(src, host, src.constant):
            selected[str(row['method'])] = dict(class_id=host['id'], name=row['name'], descriptor=row['descriptor'],
                                                code_sha256=row['code_sha256'], source_sha256=host['origin']['sha256'])
        self.selection = dict(selected_methods=selected, dispatch_rows_pruned=False,
                              unprovided_diagnostic_symbols=[self.label])
        context = dict(kind=0xb001, PC=7, UID=52, depth=0)
        report = bytearray(576)
        words = {0: 0x52454d56, 4: 14, 28: 2, 32: 55, 76: 1, 272: 1, 276: 1, 280: 1,
                 288: 1, 292: 2, 312: 55, 512: 1, 516: 1, 520: 2, 524: 4, 544: 1, 548: 1, 556: 1}
        for offset, word in words.items():
            struct.pack_into('<I', report, offset, word)
        for offset in (12, 296, 560):
            struct.pack_into('<4I', report, offset, 0xb001, 7, 52, 0)
        heap = dict(context, diagnostic=55, cleanup=0, native_error=0, exit_before_reports=0, Main=[1, 1, 0])
        failure = dict(class_id=host['id'], UID=self.caller, kind=0xb001, PC=0, depth=2)
        obs = dict(verified=True, actual_build='build', actual_PE='image', original_Context=context,
                   first_diagnostic_row=55, main_source_row=55, main_called=True, main_returned=False,
                   Main_stages=heap['Main'], heap=heap, class_failures=dict(failed=1, rows=[failure]),
                   natural_termination=True, timed_out=False, process_exit=86, context_row_drops=0,
                   full_game_ready=False)
        self.runs = {tag: dict(receipt=tag, observation=dict(deepcopy(obs), execution='run-' + tag),
                               report=bytearray(report)) for tag in ['a', 'b']}
        self.failure = self.runs['b']['observation']['class_failures']['rows'][0]

    def read(self, cls):
        return self.blobs[cls['id']]

    def prepare(self):
        with patch.object(M.LAMBDA.Q.V.I, '_cache', return_value={}):
            return M.prepare(self.sources, self.selection, self.runs, self.bank, self.text, self.read)

    def test_shared_factory_selects_original_body_only(self):
        batch = self.prepare()
        self.assertEqual(batch['kind'], 'package-instance-factory')
        self.assertEqual(batch['stop']['original_Context']['UID'], 52)
        self.assertEqual(batch['stop']['site']['UID'], self.caller)
        self.assertFalse(batch['stop']['implementation_observed'])
        self.assertEqual([r['method_id'] for r in batch['request']['compiler_requests']], [self.target])
        self.assertTrue(batch['request']['virtual_factory_dispatch_required'])
        self.assertFalse(batch['request']['factories_installed'])

    def test_single_reference_to_another_class(self):
        self.configure(initializer_only=True)
        batch = self.prepare()
        stop, request = batch['stop'], batch['request']
        self.assertEqual(stop['site']['PC'], 0)
        self.assertEqual(stop['caller']['original']['Class'], 'fixture/Host')
        self.assertEqual(stop['contract']['implementation']['owner'], 'fixture/Base')
        self.assertEqual(request['implementation_ids'], [self.target])
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [self.target])
        self.assertTrue(request['virtual_factory_dispatch_required'])
        self.assertFalse(request['implementation_observed'])
        self.assertFalse(request['dispatch_rows_pruned'])

    def configure_pair(self):
        self.configure(initializer_only=True, extra_reference=True)
        src = self.sources
        code = src.raw(src.host).code(src.raw(src.host).methods[0])['bytes']
        cp, = [op['operand']['Constant'] for op in M.PACKAGE.I.stream(code)
               if op['opcode'] == 186 and op['pc'] == 6]
        self.assertNotEqual(cp, src.constant)
        label = f"boom_batch_call_{src.host['id']}_{cp}_186"
        self.selection['unprovided_diagnostic_symbols'].append(label)
        return label, self.text.replace('55', '56').replace(self.label, label).replace(
            f',{src.constant},186', f',{cp},186')

    def test_two_sites_share_one_implementation(self):
        label, diagnostic = self.configure_pair()
        self.text += diagnostic
        batch = self.prepare()
        factories = batch['stop']['factories']
        self.assertEqual([r['observed'] for r in factories], [True, False])
        self.assertEqual([r['contract']['source_instruction']['pc'] for r in factories], [0, 6])
        self.assertEqual(batch['request']['factory_labels'], [self.label, label])
        self.assertEqual(batch['request']['implementation_ids'], [self.target])
        self.assertEqual([r['method_id'] for r in batch['request']['compiler_requests']], [self.target])

    def test_missing_peer_diagnostic(self):
        self.configure_pair()
        self.assertRaises(ValueError, self.prepare)

    def test_skip_resolved_peer(self):
        self.configure_pair()
        self.selection['unprovided_diagnostic_symbols'] = [self.label]
        self.assertEqual(self.prepare()['request']['factory_labels'], [self.label])

    def test_wrong_runtime_module(self):
        self.configure(initializer_only=True, target_module=8)
        with self.assertRaisesRegex(ValueError, 'runtime_package_module_identity_differs'):
            self.prepare()

    def test_not_a_package_method(self):
        for kwargs in (dict(target_loader='platform'), dict(target_name='elsewhere/Base'),
                       dict(target_access=1), dict(target_access=2), dict(target_access=8)):
            with self.subTest(**kwargs):
                self.configure(initializer_only=True, **kwargs)
                src = self.sources
                self.assertFalse(M.matches(src, src.host, src.constant))

    def test_already_selected_target(self):
        self.configure(initializer_only=True)
        src = self.sources
        member = M.PACKAGE.site(src, src.host, src.constant)['implementation_member']
        self.selection['selected_methods'][str(self.target)] = dict(
            class_id=src.target['id'], name='clear', descriptor='()V',
            code_sha256=member['code_sha256'], source_sha256=member['class_sha256'])
        self.assertRaises(ValueError, self.prepare)

    def test_select_missing_override(self):
        self.configure(initializer_only=True, override=True)
        override, = self.child['method_ids']
        request = self.prepare()['request']
        self.assertEqual(request['implementation_ids'], [self.target])
        self.assertEqual(request['override_ids'], [override])
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [self.target, override])
        table, = request['factory_dispatch_tables']
        self.assertEqual([r['target'] for r in table['rows']], [self.target, override])
        self.assertFalse(request['implementation_observed'])

    def test_preserve_previously_selected_override(self):
        self.configure(initializer_only=True, override=True)
        override, = self.child['method_ids']
        self.selection['selected_methods'][str(override)] = self.methods[str(override)]
        request = self.prepare()['request']
        self.assertEqual(request['override_ids'], [])
        self.assertEqual([r['method_id'] for r in request['compiler_requests']], [self.target])
        self.assertEqual(len(request['factory_dispatch_tables'][0]['rows']), 2)

    def test_changed_override_bytes(self):
        self.configure(initializer_only=True, override=True)
        self.blobs[self.child['id']] += b'\x00'
        self.assertRaises(ValueError, self.prepare)

    def test_auto_route(self):
        with patch.object(AUTO, '_load', return_value=M) as loader, patch.object(
                M.LAMBDA.Q.V.I, '_cache', return_value={}):
            batch = AUTO.prepare(self.sources, self.selection, self.runs, self.bank, self.text, self.read)
        loader.assert_called_once_with('original-entry-package-lambda')
        self.assertEqual(batch['request']['factory_label'], self.label)

    def test_stopped_at_second_of_two_callers(self):
        self.text = self.text.replace(f',{self.caller},{self.sources.constant},186',
                                      f',{self.peer},{self.sources.constant},186')
        self.assertEqual(self.prepare()['stop']['caller']['original']['UID'], self.caller)

    def test_missing_other_caller(self):
        self.selection['selected_methods'].pop(str(self.peer))
        self.assertRaises(ValueError, self.prepare)

    def test_peer_hash_changed(self):
        self.selection['selected_methods'][str(self.peer)]['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.prepare)

    def test_reports_disagree(self):
        self.failure['PC'] = 1
        self.assertRaises(ValueError, self.prepare)

    def test_same_execution_twice(self):
        self.runs['b'] = self.runs['a']
        self.assertRaises(ValueError, self.prepare)

    def test_non_initializer_call_rejected(self):
        for run in self.runs.values():
            run['observation']['class_failures']['rows'][0]['UID'] = self.peer
        self.assertRaises(ValueError, self.prepare)

    def test_helper_routes_protected_reference_and_overrides_together(self):
        self.configure(factory_access=0x100a, target_access=4, override=True)
        with patch.object(AUTO.ENTRY.DIAG.REPLAY, '_compile_rows', return_value={}) as compiler:
            compiled = self.compile_bound()
        compiler.assert_called_once()
        self.assertEqual(compiled['route']['kind'], 'package-instance-factory')
        self.assertEqual(compiled['route']['stop']['site']['UID'], self.caller)
        self.assertEqual(compiled['batch']['implementation_ids'], [self.target])
        self.assertEqual(compiled['batch']['override_ids'], [self.child['method_ids'][0]])
        self.assertEqual(compiler.call_args.args[0], compiled['batch']['compiler_requests'])
        self.assertEqual(compiled['compilation']['compiler_invocations'], 1)
        self.assertFalse(compiled['compilation']['implementation_observed'])
        self.assertFalse(compiled['compilation']['factories_installed'])

    def test_helper_requires_private_static_synthetic_method(self):
        for flags in (9, 10, 0x1002, 0x1008, 0x1009, 0x100c):
            with self.subTest(flags=flags):
                self.configure(factory_access=flags)
                self.assertFalse(M.matches(self.sources, self.sources.host, self.sources.constant))
                self.assertRaises(ValueError, self.prepare)

    def test_helper_requires_exact_instruction(self):
        self.configure(factory_access=0x100a)
        for run in self.runs.values():
            run['observation']['class_failures']['rows'][0]['PC'] = 1
        self.assertRaises(ValueError, self.prepare)

    def test_helper_rechecks_runtime_module(self):
        self.configure(factory_access=0x100a, target_access=4, target_module=9)
        self.assertRaises(ValueError, self.prepare)

    def test_helper_preserves_public_method_route(self):
        self.configure(factory_access=0x100a, target_access=1)
        self.assertFalse(M.matches(self.sources, self.sources.host, self.sources.constant))

    def bound_factory(self, *, target_access=4, **kwargs):
        self.configure(bound=True, target_access=target_access, **kwargs)
        # Failure belongs to a different class. The factory starts after aload_0.
        for run in self.runs.values():
            run['observation']['class_failures']['rows'][0].update(PC=1, class_id=self.sources.target['id'])
        self.selection.update(selected_function_sha256=self.functions)
        self.selection['selected_methods'][str(self.target)] = self.methods[str(self.target)]

    def compile_bound(self, **kwargs):
        load = AUTO._load
        with patch.object(AUTO, '_load', lambda name: M if name == 'original-entry-package-lambda' else load(name)), \
                patch.object(M.LAMBDA.Q.V.I, '_cache', return_value={}):
            return AUTO.compile_entry(self.sources, self.selection, self.runs, self.bank, self.text, self.read,
                                      compiler=None, lock=None, jdk=None, ir=None, work=None, classes=[], **kwargs)

    def test_package_owner_public_method_retains_virtual_dispatch(self):
        self.bound_factory(target_access=1, target_class_access=0x20, interface_access=0x600)
        with patch.object(AUTO.ENTRY.DIAG.REPLAY, '_compile_rows') as compiler:
            result = self.compile_bound()
        compiler.assert_not_called()
        contract = result['route']['stop']['contract']
        self.assertEqual(contract['rule'], M.PACKAGE.BOUND_OWNER_RULE)
        self.assertEqual(contract['invocation']['receiver_source'], 'capture0')
        self.assertEqual(contract['interface_package_access']['original_module_id'], 7)
        self.assertTrue(M.RUNTIME.domain(contract))
        table, = result['batch']['factory_dispatch_tables']
        self.assertEqual(table['resolved_method'], self.target)
        self.assertEqual(result['batch']['retained_implementation_ids'], [self.target])
        self.assertTrue(result['batch']['factory_only'])
        self.assertFalse(result['batch']['dispatch_rows_pruned'])

    def test_package_owner_rechecks_module_of_both_classes(self):
        for mismatch in (dict(target_module=8), dict(interface_module=8)):
            with self.subTest(mismatch=mismatch):
                self.bound_factory(target_access=1, target_class_access=0x20, interface_access=0x600, **mismatch)
                self.assertRaises(ValueError, self.compile_bound)

    def test_package_owner_rejects_wrong_method_kind_and_public_owner(self):
        for flags in (1, 2, 9, 0x101, 0x401):
            self.bound_factory(target_access=flags, target_class_access=0x21 if flags == 1 else 0x20)
            with self.subTest(flags=flags):
                self.assertFalse(M.matches(self.sources, self.sources.host, self.sources.constant, bound=True))

    def test_package_owner_requires_unchanged_declaration(self):
        self.bound_factory(target_access=1, target_class_access=0x20)
        contract = self.compile_bound()['route']['stop']['contract']
        altered = deepcopy(contract)
        altered['module_access']['declaring_Class_module_record']['raw_access'] |= 1
        self.assertFalse(M.RUNTIME.domain(altered))
        self.assertFalse(M.RUNTIME.domain(dict(contract, captures=[])))
        self.assertFalse(M.RUNTIME.domain(dict(contract, rule=M.PACKAGE.RULE)))

    def test_bound_retained_body_only_needs_factory(self):
        self.bound_factory()
        with patch.object(AUTO.ENTRY.DIAG.REPLAY, '_compile_rows') as compiler:
            result = self.compile_bound()
        compiler.assert_not_called()
        self.assertIsNone(result['compilation'])
        self.assertEqual(result['route']['kind'], 'bound-package-factory')
        stop = result['route']['stop']
        self.assertNotEqual(stop['site']['class_id'], stop['caller']['original']['ClassID'])
        self.assertEqual(stop['contract']['invocation']['receiver_source'], 'capture0')
        batch = result['batch']
        self.assertTrue(batch['factory_only'] and batch['virtual_factory_dispatch_required'])
        self.assertEqual(batch['retained_implementation_ids'], [self.target])
        self.assertFalse(batch['compiler_requests'] or batch['implementation_observed'] or batch['dispatch_emitted'])

    def test_bound_uncompiled_override_is_requested(self):
        self.bound_factory(override=True)
        override, = self.child['method_ids']
        with patch.object(AUTO.ENTRY.DIAG.REPLAY, '_compile_rows', return_value={}) as compiler:
            result = self.compile_bound()
        self.assertEqual([r['method_id'] for r in compiler.call_args.args[0]], [override])
        self.assertEqual(result['batch']['override_ids'], [override])
        self.assertEqual(len(result['batch']['factory_dispatch_tables'][0]['rows']), 2)
        self.assertEqual(result['compilation']['compiler_invocations'], 1)

    def test_bound_wrong_instruction_rejected(self):
        self.bound_factory()
        for run in self.runs.values():
            run['observation']['class_failures']['rows'][0]['PC'] = 0
        self.assertRaises(ValueError, self.compile_bound)

    def test_bound_missing_caller_body_rejected(self):
        self.bound_factory()
        self.functions.pop(f'boom_m{self.caller}_body')
        self.assertRaises(ValueError, self.compile_bound)

    def test_bound_wrong_module_rejected(self):
        self.bound_factory(target_module=8)
        self.assertRaises(ValueError, self.compile_bound)

    def test_bound_changed_declaration_rejected(self):
        self.bound_factory()
        self.selection['selected_methods'][str(self.target)]['code_sha256'] = '7' * 64
        self.assertRaises(ValueError, self.compile_bound)

    def test_unknown_stub(self):
        self.selection['unprovided_diagnostic_symbols'].clear()
        self.assertRaises(ValueError, self.prepare)

    def test_stale_diagnostic(self):
        self.text = self.text.replace(f',{self.caller},{self.sources.constant},186',
                                      f',999,{self.sources.constant},186')
        self.assertRaises(ValueError, self.prepare)

    def test_missing_initialization(self):
        for run in self.runs.values():
            run['observation']['class_failures'] = dict(failed=0, rows=[])
        self.assertRaises(ValueError, self.prepare)

    def test_pruned_dispatch(self):
        self.selection['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.prepare)


if __name__ == '__main__':
    unittest.main()
