"""Source/identity/state guards for the original blit child; no GPU or ML64."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('blit_source_guards', ROOT / 'scripts/vulkan-blit-screen-source.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)
MANIFEST = None


class BlitSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kernel = S.KERNEL.read_text()
        if MANIFEST:
            cls.manifest = json.loads(MANIFEST.read_text())
            cls.source = json.loads(S.checked(cls.manifest['source_model']).read_text())
            cls.raw = {u['stage']: S.checked(u['SPIRV']).read_bytes() for u in cls.manifest['units']}
            cls.model = S.project(cls.manifest, cls.source, **cls.raw)

    def required_assets(self):
        if not MANIFEST:
            self.skipTest('explicit locked641 manifest not supplied; no substitute shader fixture')

    def test_exact_original_program_four_positions_and_six_indices(self):
        self.required_assets()
        self.assertEqual(self.model['vertices'], [[0., 0., 0.], [1., 0., 0.], [1., 1., 0.], [0., 1., 0.]])
        self.assertEqual(self.model['indices'], [0, 1, 2, 2, 3, 0])
        self.assertEqual(self.model['abi']['vertex_stride'], 12)

    def test_erased_or_unvalidated_manifest_refused(self):
        self.required_assets()
        for key in ('verified', 'complete_actual_canonical_SPIRV_equal', 'main_tokens_preserved', 'integrated_glslang_SPIRV_Tools_validation'):
            m = copy.deepcopy(self.manifest)
            del m[key]
            with self.assertRaises(ValueError):
                S.project(m, self.source, **self.raw)

    def test_changed_shader_module_or_canonical_identity_refused(self):
        self.required_assets()
        m = copy.deepcopy(self.manifest)
        m['units'][0]['canonical_SPIRV']['digest']['sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            S.project(m, self.source, **self.raw)
        raw = dict(self.raw)
        raw['fragment'] = raw['fragment'][:-4] + b'\x00\x00\x00\x00'
        with self.assertRaises(ValueError):
            S.project(self.manifest, self.source, **raw)

    def test_different_quad_diagonal_stride_or_vertex_refused(self):
        self.required_assets()
        for key, value in (('indices', [0, 1, 3, 1, 2, 3]), ('stride', 16), ('vertices', [[0., 0., 1.]] * 4)):
            source = copy.deepcopy(self.source)
            source['draw'][key] = value
            with self.assertRaises(ValueError):
                S.project(self.manifest, source, **self.raw)

    def test_extra_uniform_push_or_sampler_namespace_refused(self):
        self.required_assets()
        for key, value in (('uniforms', [{'name': 'madeUp'}]), ('push_constants', [0]), ('descriptors', [])):
            source = copy.deepcopy(self.source)
            source[key] = value
            with self.assertRaises(ValueError):
                S.project(self.manifest, source, **self.raw)

    def test_model_replay_keeps_actual_shader_bytes(self):
        self.required_assets()
        S.validate_model(json.loads(json.dumps(self.model)))
        for stage in self.raw:
            self.assertEqual(bytes.fromhex(self.model[stage + '_SPIRV_hex']), self.raw[stage])

    def test_stale_model_or_module_cannot_render_readonly_data(self):
        self.required_assets()
        for mutate in (lambda m: m['abi'].__setitem__('color_write_mask', 15),
                       lambda m: m.__setitem__('source_identity', '0' * 64),
                       lambda m: m.__setitem__('fragment_SPIRV_hex', '0' * len(m['fragment_SPIRV_hex']))):
            m = copy.deepcopy(self.model)
            mutate(m)
            with self.assertRaises(ValueError):
                S.data_assembly(m)

    def test_generated_asset_data_stays_readonly(self):
        self.required_assets()
        data = S.data_assembly(self.model)
        self.assertTrue(data.startswith('.const\n'))
        self.assertNotRegex(data, r'(?m)^\.data\??\s*$')
        self.assertEqual(data.count('PUBLIC ' + S.POOL), 1)

    def test_fragment_cannot_replace_wrapper(self):
        self.required_assets()
        with self.assertRaises(ValueError):
            S.assembly(self.model, self.kernel + 'END\n')
        with self.assertRaises(ValueError):
            S.assembly(self.model, self.kernel.replace('\n', '\r\n'))

    def test_only_public_lower_calls_no_queue_presentation_or_device_close(self):
        extern = set(re.findall(r'^EXTERN (\w+):PROC$', self.kernel, re.M))
        self.assertEqual(extern, S.IMPORTS)
        for forbidden in ('vkQueueSubmit', 'vkQueuePresentKHR', 'vkDeviceWaitIdle', 'vkDestroyDevice', 'vkr_', 'vf_'):
            self.assertNotIn(forbidden, self.kernel)

    def test_public_operations_defined_once(self):
        names = re.findall(r'^PUBLIC (\w+)$', self.kernel, re.M)
        self.assertEqual(set(names), S.EXPORTS - {S.POOL})
        self.assertEqual(len(names), len(set(names)))

    def test_nonleaf_native_frames_aligned_and_no_global_mutable_state(self):
        for name, size in re.findall(r'^BS_FRAME (\w+),(\d+)', self.kernel, re.M):
            self.assertEqual(int(size) % 16, 0, name)
        self.assertNotRegex(self.kernel, r'(?m)^\.data\??\s*$')

    def test_machine_outputs_restricted_before_external_input_reads(self):
        with self.assertRaisesRegex(ValueError, 'output'):
            S.build(ROOT / 'not-ignored-blit-output', shader_manifest='unused', lower_candidate='unused', lower_verification='unused')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--shader-manifest', type=Path)
    args, rest = p.parse_known_args()
    MANIFEST = args.shader_manifest
    unittest.main(argv=[sys.argv[0], *rest])
