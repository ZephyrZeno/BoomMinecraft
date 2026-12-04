"""Real managed-input capture to original GUI shaders, with owned-image pixel checks."""
import argparse
import ctypes as C
import json
from pathlib import Path
import struct
import sys
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import vulkan_gui_uniform_capture_source as S

N = S.M.module('capture_GPU_real_heap_fixture', ROOT / 'tests/vulkan_gui_uniform_capture_native.py')
G = S.M.module('capture_GPU_original_GUI_fixture', ROOT / 'tests/vulkan_gui_pipeline_runtime_native.py')


def scene_values(index):
    model, projection = [0.0] * 16, [0.0] * 16
    for at in (0, 5, 10, 15):
        model[at] = projection[at] = 1.0
    model[14] = (0.6, 0.8, 0.4)[index]
    if index == 2:
        model[0] = model[5] = 0.5
        model[12] = model[13] = 0.5
    color = ((1.0, 0.5, 0.75, 0.75), (0.2, 1.0, 0.2, 1.0), (0.25, 1.0, 0.5, 0.5))[index]
    return model, projection, color


def run(args):
    out = args.output.resolve()
    S.need(out.is_relative_to(ROOT / '.boom') and not out.exists(), 'Fresh ignored GPU result directory')
    out.mkdir(parents=True)
    ref = S.artifact(args.machine_verification)
    machine = S.read(ref)
    S.need(machine['schema'] == 'vulkan_gui_uniform_capture_gpu_machine_v1' and machine['verified'] and
           machine['inputs_before_after_equal'] and machine['ML'] == 0 and machine['LINK'] == 1,
           'New ten-object composition authority, no substituted old DLL receipt')
    capture_ref = machine['capture_machine']
    capture = S.read(capture_ref)
    S.need(capture['runtime_DLL'] == machine['runtime_DLL'], 'One exact ASM runtime shared by capture and GPU')
    physical = S.read(machine['physical_checkpoint'])
    S.need(physical['verified'] and physical['DLL'] == machine['DLL'] and
           physical['all_ten_actual_objects_materialized'] and len(physical['units']) == 10 and
           {row['role']: row['object'] for row in physical['units']} ==
           {row['role']: row['object'] for row in machine['units']} and len(physical['frames']) == 87,
           'All ten actual objects, exact new DLL and all87 runtime frames')
    inputs = S.unique([ref, capture_ref, machine['gui_machine'], machine['DLL'], machine['runtime_DLL'],
        machine['physical_checkpoint'], S.artifact(__file__), S.artifact(N.__file__), S.artifact(G.__file__),
        S.artifact(G.N.__file__), S.artifact(G.N.S.__file__), *machine['inputs']])
    for item in inputs:
        S.checked(item)
    result = {}
    snapshots = []

    def consume(capture_scene, library):
        api = G.Api(S.checked(machine['DLL']))
        api.open_diagnostic_output = out
        S.need(api.dll._handle == library._handle, 'GPU and actual managed-input capture use the same DLL instance')
        original = G.scene_packet
        order = []

        def managed_scene(selected_api, index):
            S.need(selected_api is api and index == len(order), 'Three draws preserve the requested scene order')
            packet, facts = capture_scene(*scene_values(index))
            raw = packet.bytes()
            S.need(len(raw) == 176 and struct.unpack_from('<4I', raw) == (2, 1, 1, 144),
                   'The real ASM composer publishes a full program1 Ready176')
            # The GPU oracle uses the actual captured payload, not an invented
            # Python writer packet. Scene placement is separately constrained.
            actual = dict(ModelView=list(struct.unpack_from('<16f', raw, 32)),
                Proj=list(struct.unpack_from('<16f', raw, 96)),
                ColorModulator=list(struct.unpack_from('<4f', raw, 160)), payload_hex=raw[32:].hex())
            for key in actual:
                S.need(facts[key] == actual[key], 'Scene facts come from the actual Ready payload')
            expected = struct.pack('<36f', *scene_values(index)[0], *scene_values(index)[1], *scene_values(index)[2])
            S.need(raw[32:] == expected, 'Real managed fields retain the exact native scene domain')
            order.append(index)
            snapshots.append(S.save(out / ('captured-scene-' + str(index) + '.json'),
                dict(program=1, Ready176_hex=raw.hex(), facts=actual, source='actual managed-heap ASM capture')))
            return packet, actual

        try:
            G.scene_packet = managed_scene
            result.update(G.run(api))
        finally:
            G.scene_packet = original
        S.need(order == [0, 1, 2] and result['verified'], 'Exactly three managed captures drive the completed GPU frame')

    try:
        cpu = N.run(S.checked(capture_ref), out / 'CPU-verification.json',
                    scene_consumer=consume, composition_machine=ref)
        inputs += [cpu, *snapshots]
        for item in inputs:
            S.checked(item)
        return S.save(out / 'verification.json', dict(schema='vulkan_gui_uniform_capture_GPU_native_v1', verified=True,
            machine_verification=ref, CPU_capture_verification=cpu, captured_scenes=snapshots,
            same_DLL_managed_capture_and_Vulkan_execution=True, managed_input_capture_count=3,
            real_ASM_heap_FLS_FMAP_array_read_and_Ready=True, GPU=result,
            actual_indexed_draws=3, actual_readback_RGBA_pixels=16, actual_readback_bytes=64,
            actual_original_GUI_shader_fetch=True, controlled_native_scene_and_static_cells=True,
            original_Java_entry_shader_registry_and_production_roots=False,
            original_GL_coordinate_equivalence=False, presented_GUI_pixels_read_back=False,
            JVM_accounts_or_game_executed=False, full_game_ready=False,
            inputs=inputs, inputs_before_after_equal=True))
    except BaseException as error:
        S.save(out / 'first-failure.json', dict(verified=False, error=repr(error), traceback=traceback.format_exc(),
            machine_verification=ref, actual_GPU_result_if_completed=result, inputs=inputs))
        raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute-root-native', action='store_true')
    parser.add_argument('--machine-verification', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    S.need(args.execute_root_native, 'Explicit real GPU fixture mode required')
    print(json.dumps(run(args)), flush=True)
