"""Finite client source admission guards; original resources stay outside Git.

Use --input with an explicit retained source subset/locked archive manifest to
exercise the real 21-Class input. No compiler, assembler or runtime is started.
"""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('client_vulkan_call_test_source', ROOT/'scripts/client-vulkan-call-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
OPTIONS = None


class BoundaryTests(unittest.TestCase):
    def test_unknown_profile_rejected_before_inputs(self):
        with self.assertRaisesRegex(ValueError, 'profile'):
            S.project(None, None, None, None, None, None, profile='fake-ready')

    def test_output_cannot_write_formal_tree(self):
        target = ROOT/'scripts/client-vulkan-generated-should-not-exist.json'
        self.assertFalse(target.exists())
        with self.assertRaisesRegex(ValueError, 'Fresh ignored'):
            S.main(['--input', 'not-opened', '--output', str(target)])
        self.assertFalse(target.exists())


class OriginalClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if OPTIONS is None or OPTIONS.input is None:
            raise unittest.SkipTest('Supply --input; original Minecraft/LWJGL Classes are not bundled in Git')
        cls.args, cls.kwargs, cls.inputs = S.load_inputs(OPTIONS.input)
        cls.expected = S.project(*cls.args, **cls.kwargs)

    def args_copy(self):
        return copy.deepcopy(self.args)

    def reject(self, args, **kwargs):
        with self.assertRaises(ValueError):
            S.project(*args, **{**self.kwargs, **kwargs})

    def test_real_Class_Code_and_all_source_calls(self):
        m = self.expected
        self.assertEqual((m['source_Class_count'], m['source_method_count'], m['source_edges_verified']), (21, 172, 1078))
        self.assertEqual((len(m['finite_chain']), len(m['sites'])), (15, 73))
        self.assertEqual(sum(v['native_declaration'] for v in m['methods']), 57)
        self.assertTrue(all(v['source_verified'] for v in m['methods']))
        self.assertTrue(all(v['source_admitted'] for v in m['sites']))

    def test_invokedynamic_remains_a_separate_source_linkage_requirement(self):
        sites = self.expected['invokedynamic_sites']
        self.assertEqual(len(sites), 39)
        self.assertTrue(all(v['opcode'] == 186 and v['source_verified'] for v in sites))
        self.assertTrue(all(v['runtime_admitted'] is False for v in sites))
        self.assertTrue(any(v['source_bootstrap']['bootstrap']['owner'] == 'java/lang/invoke/StringConcatFactory' for v in sites))
        self.assertFalse(self.expected['transitive_runtime_closure_claimed'])

    def test_original_quad_sampler_and_alpha_LOAD_requirements(self):
        m = self.expected
        d = m['shader_source_model']['draw']
        self.assertEqual(d['vertices'], [[0., 0., 0.], [1., 0., 0.], [1., 1., 0.], [0., 1., 0.]])
        self.assertEqual(d['indices'], [0, 1, 2, 2, 3, 0])
        self.assertEqual(d['stride'], 12)
        self.assertEqual(m['state_policy']['color_write_mask'], [True, True, True, False])
        self.assertFalse(m['state_policy']['clear_destination'])
        self.assertTrue(m['state_policy']['record_only'])
        self.assertFalse(m['false_blend_branch_supported'])

    def test_source_admission_never_grants_runtime_or_fake_GL(self):
        m = self.expected
        self.assertTrue(m['source_verified'])
        for key in ('runtime_admitted', 'generated_ASM', 'actual_client_graph_linked', 'full_game_ready'):
            self.assertIs(m[key], False)
        self.assertEqual(m['exported_runtime_symbols'], [])
        self.assertEqual(len(m['blocked_requirements']), 9)
        self.assertTrue(all(v['fulfilled'] is False for v in m['blocked_requirements']))
        self.assertTrue(all(v['runtime_admitted'] is False for v in m['methods']+m['sites']))
        self.assertFalse(m['capability_requirements']['frame']['use_647_draw_as_Java_blit'])
        self.assertEqual(m['capability_requirements']['gateway']['production_callback_mask'], 0)
        self.assertFalse(m['capability_requirements']['gateway']['current_VM_130_root_span_registered'])

    def test_Client_namespace_and_original_bootstrap_source_only(self):
        ns = self.expected['namespace']
        self.assertEqual((ns['Object_array']['id'], ns['type_capacity'], ns['field_capacity']), (64876, 123645, 236692))
        main = next(v for v in self.expected['methods'] if v['owner'] == 'net/minecraft/client/main/Main')
        self.assertEqual((main['ClassID'], main['method_UID']), (53672, 521781))
        self.assertEqual(ns['bootstrap_source_comparison']['common'], 16913)
        self.assertFalse(ns['bootstrap_source_comparison']['machine_equivalence_claimed'])

    def test_GL_declaration_has_no_executable_machine_target(self):
        site = next(v for v in self.expected['sites'] if v['target']['owner'] == 'org/lwjgl/opengl/GL11C'
                    and v['target']['name'] == 'glDrawElements')
        d = site['source_target_declaration']
        self.assertTrue(d['exact_original_declaration_found'])
        self.assertFalse(d['executable_machine_entry_admitted'])
        self.assertFalse(d['actual_receiver_or_dispatch_target_observed'])
        native = next(v for v in self.expected['methods'] if v['owner'] == 'org/lwjgl/opengl/GL11C'
                      and v['name'] == 'nglDrawElements')
        self.assertEqual(native['method_UID'], 567555)
        self.assertTrue(native['native_declaration'])
        self.assertIsNone(native['Code_SHA256'])
        self.assertFalse(native['runtime_admitted'])

    def test_Window_hint_and_capability_side_effects_stay_unimplemented(self):
        w = self.expected['window_source_effects']
        self.assertEqual([(v['PC'], v['hint'], v['value']) for v in w['original_hints']],
                         [(210, 139265, 196609), (217, 139275, 221185), (223, 139266, 3),
                          (229, 139267, 2), (236, 139272, 204801), (242, 139270, 1)])
        self.assertEqual(w['required_NO_API_hint'], dict(hint=139265, value=0, applied=False))
        self.assertEqual((w['original_capabilities_PC'], w['discarded_result_PC']), (428, 431))
        self.assertFalse(w['capability_TLS_function_and_query_consumers_adapted'])
        self.assertFalse(w['fake_capability_object_allowed'])
        self.assertTrue(any(v['role'] == 'single_original_frame_present' and v['PC'] == 13
                            for v in self.expected['sites']))

    def test_server_side_and_fingerprint_rejected(self):
        for key, value in [('side', 'server'), ('input_fingerprint', 'f967'+'0'*60)]:
            a = self.args_copy()
            a[0][key] = value
            self.reject(a)

    def test_server_array_and_capacities_rejected(self):
        for key, value in [('Object_array', dict(id=58257, descriptor='[Ljava/lang/Object;', defining_loader='bootstrap', component=4591)),
                           ('type_capacity', 111975), ('field_capacity', 195063), ('method_capacity', 530837)]:
            a = self.args_copy()
            a[0][key] = value
            self.reject(a)

    def test_epoch_JDK_and_bootstrap_machine_claim_rejected(self):
        for key in ('source_epoch_sha256', 'jdk_fingerprint'):
            a = self.args_copy()
            a[0][key] = '0'*64
            self.reject(a)
        a = self.args_copy()
        a[0]['bootstrap_source_comparison']['machine_equivalence_claimed'] = True
        self.reject(a)

    def test_Class_sha_and_unbound_raw_Class_rejected(self):
        a = self.args_copy()
        name = a[1][0]['name']
        a[2][name] += b'\0'
        self.reject(a)
        a = self.args_copy()
        a[2]['forged/Extra'] = a[2][name]
        self.reject(a)

    def test_Class_loader_and_declared_field_differ_rejected(self):
        for edit in ('loader', 'field'):
            a = self.args_copy()
            if edit == 'loader':
                a[1][0]['origin']['loader'] = 'bootstrap'
            else:
                a[1][0]['fields'][0]['descriptor'] = 'I'
            self.reject(a)

    def test_numeric_Class_remapping_cannot_alias_server(self):
        a = self.args_copy()
        row = next(v for v in a[1] if v['name'] == 'net/minecraft/client/main/Main')
        row['id'] = 49839
        for v in a[3]:
            if v['owner'] == row['name']:
                v['client_ClassID'] = 49839
        self.reject(a)

    def test_duplicate_Class_and_method_ordinal_tables_rejected(self):
        a = self.args_copy()
        a[1].append(copy.deepcopy(a[1][0]))
        self.reject(a)
        a = self.args_copy()
        a[1][0]['method_ids'][1] = a[1][0]['method_ids'][0]
        self.reject(a)

    def test_method_UID_slot_Code_and_descriptor_mismatch_rejected(self):
        for key, value in [('client_method_UID', 491841), ('declared_slot', 0), ('Code_SHA256', '0'*64), ('descriptor', '()V')]:
            a = self.args_copy()
            a[3][0][key] = value
            self.reject(a)

    def test_wrong_CP_target_descriptor_or_opcode_rejected(self):
        for edit in ('CP', 'descriptor', 'opcode'):
            a = self.args_copy()
            e = next(v for v in a[3] if v['calls'])['calls'][0]
            if edit == 'CP':
                e['constant'] += 1
            elif edit == 'descriptor':
                e['target']['descriptor'] = '(I)V'
            else:
                e['opcode'] = 184 if e['opcode'] != 184 else 182
            self.reject(a)

    def test_incomplete_or_fake_selected_inventory_rejected(self):
        a = self.args_copy()
        a[3].pop()
        self.reject(a)
        a = self.args_copy()
        a[3][0]['batch'] = dict(runtime_selected_or_callable=True)
        self.reject(a)

    def test_chain_wrong_PC_CP_or_duplicate_site_rejected(self):
        for edit in ('PC', 'CP', 'duplicate'):
            a = self.args_copy()
            if edit == 'duplicate':
                a[4][0]['calls'].append(copy.deepcopy(a[4][0]['calls'][0]))
            else:
                a[4][0]['calls'][0][edit] += 1
            self.reject(a)

    def test_capability_side_effect_and_flip_cannot_be_dropped(self):
        for name in ('capabilities', 'swap'):
            a = self.args_copy()
            for n in a[4]:
                n['calls'][:] = [e for e in n['calls'] if e['target']['name'] !=
                                ('createCapabilities' if name == 'capabilities' else 'glfwSwapBuffers')]
            self.reject(a)

    def test_sampling_blending_and_alpha_changes_rejected(self):
        for key, value in [('sampler', 'linear-repeat'), ('blend', True), ('source_disable_blend_argument', False),
                           ('color_write_mask', [True]*4), ('negative_height_viewport', False)]:
            policy = S.default_policy()
            policy[key] = value
            self.reject(self.args, policy=policy)

    def test_clear_instead_of_LOAD_or_double_present_rejected(self):
        for key, value in [('clear_destination', True), ('destination_load', 'clear-zero'), ('record_only', False),
                           ('present_boundary', 'renderer.draw')]:
            policy = S.default_policy()
            policy[key] = value
            self.reject(self.args, policy=policy)

    def test_other_shader_and_forged_draw_contract_rejected(self):
        a = self.args_copy()
        p = json.loads(a[5]['program'])
        p['vertex'] = 'position_color'
        a[5]['program'] = json.dumps(p).encode()
        self.reject(a)
        a = self.args_copy()
        a[5]['model']['draw']['indices'] = [0, 1, 2]
        self.reject(a)

    def test_original_shader_Class_and_arithmetic_change_rejected(self):
        a = self.args_copy()
        a[5]['classes']['numeric_types'] += b'\0'
        self.reject(a)
        a = self.args_copy()
        a[5]['fragment'] = a[5]['fragment'].replace(b'texture(', b'textureLod(')
        self.reject(a)

    def test_transform_version_and_resource_epoch_invalidate_source_cache(self):
        name = self.args[1][0]['name']
        original = self.args[1][0]['origin']['sha256']
        transform = dict(order=0, transformer='source-audit-identity', version='1', owner=name,
                         input_sha256=original, output_sha256=original)
        first = S.project(*self.args, **{**self.kwargs, 'transform_chain': [transform]})
        transform['version'] = '2'
        second = S.project(*self.args, **{**self.kwargs, 'transform_chain': [transform]})
        third = S.project(*self.args, **{**self.kwargs, 'resource_epoch': 'resource-reload-2'})
        self.assertEqual(len({v['cache_key'] for v in (self.expected, first, second, third)}), 4)
        self.assertTrue(all(v['runtime_admitted'] is False for v in (first, second, third)))

    def test_transform_output_and_order_require_new_source_admission(self):
        row = self.args[1][0]
        transform = dict(order=0, transformer='audit', version='1', owner=row['name'],
                         input_sha256=row['origin']['sha256'], output_sha256='0'*64)
        self.reject(self.args, transform_chain=[transform])
        transform['output_sha256'] = transform['input_sha256']
        transform['order'] = 1
        self.reject(self.args, transform_chain=[transform])

    def test_dynamic_resource_cache_requires_generations_not_integer_Vk_handles(self):
        c = self.expected['resource_cache_contract']
        self.assertTrue(c['raw_Java_integer_is_not_Vk_handle'])
        self.assertFalse(c['dynamic_registry_implemented'])
        self.assertTrue(any('device session' in v for v in c['required_key_fields']))
        self.assertIn('never cache a lease', c['frame_capability'])

    def test_pure_projection_has_no_file_tool_or_input_mutation(self):
        before = copy.deepcopy(self.args)
        with mock.patch.object(Path, 'open', side_effect=AssertionError('pure project performed file I/O')), \
                mock.patch('subprocess.Popen', side_effect=AssertionError('pure project started a tool')):
            actual = S.project(*self.args, **self.kwargs)
        self.assertEqual(actual, self.expected)
        self.assertEqual(before, self.args)

    def test_retained_reader_never_opens_old_candidate_cache(self):
        original = S.checked
        observed = []
        def check(ref):
            self.assertNotIn('batch-compile', ref['path'].replace('\\', '/'))
            self.assertFalse(ref['path'].endswith(('.obj', '.asm')))
            observed.append(ref['path'])
            return original(ref)
        with mock.patch.object(S, 'checked', side_effect=check):
            args, kwargs, _ = S.load_inputs(OPTIONS.input)
        self.assertEqual(S.project(*args, **kwargs), self.expected)
        self.assertGreater(len(observed), 3)


def main():
    global OPTIONS
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path)
    parser.add_argument('--receipt', type=Path)
    OPTIONS = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    if OPTIONS.receipt:
        target = OPTIONS.receipt.resolve()
        S.require(any(target.is_relative_to(ROOT/n) for n in ('.boom', 'target', 'dist')) and not target.exists(), 'Fresh ignored test receipt required')
        inputs = getattr(OriginalClientTests, 'inputs', [])
        for ref in inputs:
            S.checked(ref)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(dict(verified=result.wasSuccessful(), cases_run=result.testsRun,
            failures=len(result.failures), errors=len(result.errors), skipped=len(result.skipped),
            original_input_exercised=OPTIONS.input is not None and hasattr(OriginalClientTests, 'expected'),
            source=S.artifact(S.__file__), tests=S.artifact(__file__), inputs=inputs,
            inputs_before_after_equal=True, source_only=True, ML_LINK_Native_GPU_Guest_Git=False), indent=2)+'\n', encoding='utf-8')
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
