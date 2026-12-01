"""Root-only real-GPU finite GL clip-depth and image-row coordinate tests."""
from pathlib import Path
import argparse
import importlib.util
import json
import struct
import sys
import traceback

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p/'Cargo.toml').is_file())
sp = importlib.util.spec_from_file_location('coordinate707_native_base', ROOT/'tests/vulkan_gui_pipeline_runtime_native.py')
L = importlib.util.module_from_spec(sp)
sp.loader.exec_module(L)
L.G = 'boom_vulkan_gui_coordinates_'
N, S = L.N, L.N.S


def scene(api, index, depth):
    model = [0.0]*16
    projection = [0.0]*16
    for at in (0, 5, 10, 15):
        model[at] = projection[at] = 1.0
    model[14] = depth
    if index == 2:
        model[0] = model[5] = 0.5
        model[12] = model[13] = 0.5
    color = ((1.0, 0.5, 0.75, 0.75), (0.2, 1.0, 0.2, 1.0), (0.25, 1.0, 0.5, 0.5))[index]
    raw = struct.pack('<4I36f', 0x31554942, 1, 1, 7, *model, *projection, *color)
    source, ready = N.Block(160), N.Block(176)
    source.put(raw)
    N.need(api.call('boom_ui_uniform_snapshot_write_v1', source.p, 160, ready.p, 176) == 0,
        'Real original scalar-packing ASM writer')
    N.need(ready.bytes()[32:] == raw[16:], 'Exact distinct immutable payload')
    return ready, dict(ModelView=list(struct.unpack('<16f', raw[16:80])),
        ColorModulator=list(struct.unpack('<4f', raw[144:160])))


def reference(items, width, height, clear):
    vertex = [L.f32(x/255) for x in (128, 192, 64, 128)]
    colors = [[L.f32(vertex[i]*s['ColorModulator'][i]) for i in range(4)] for s in items]
    pixels = []
    for y in range(height):
        for x in range(width):
            dest, stored_depth = list(clear), 1.0
            for i, s in enumerate(items):
                original_z = s['ModelView'][14]
                # Independent original GL clip-volume reference, followed by
                # the standard [0,1] window-depth map. Image rows are top first.
                if not -1 <= original_z <= 1:
                    continue
                if i == 2 and not (x >= width//2 and y < height//2):
                    continue
                window_depth = (original_z+1)*0.5
                if window_depth <= stored_depth:
                    dest = L.blend(colors[i], dest)
                    stored_depth = window_depth
            pixels.extend(dest)
    return bytes(pixels)


def run_case(api, depths):
    session = N.Session(api)
    renderer, owners, packets, items = N.Block(8192), [], [], []
    initialized = False
    width = height = 4
    clear = [20, 40, 80, 96]
    try:
        for index, depth in enumerate(depths):
            packet, item = scene(api, index, depth)
            packets.append(packet)
            items.append(item)
            owner = N.Block(2048)
            owners.append(owner)
            N.need(api.own('init', owner.p, session.side.p, session.base.p) == 0 and
                api.own('open', owner.p, packet.p, 176) == 0, 'Real immutable uniform upload owner')
        before = [p.bytes() for p in packets]
        N.need(api.gui('init', renderer.p, session.side.p, session.base.p, api.pool) == 0,
            'Distinct coordinate owner initialized with actual pool')
        initialized = True
        cfg = bytearray(128)
        packed = sum(v << (8*i) for i, v in enumerate(clear))
        struct.pack_into('<16I', cfg, 0, 0x31435047, 1, 128, 1, width, height,
            0xff, 15, 1, 0, 0, 0, 0, packed, 0x3f800000, 2)
        struct.pack_into('<3Q', cfg, 64, *[o.p for o in owners])
        struct.pack_into('<8I', cfg, 88, 0, 0, width, height, 0, 0, width, height)
        old = bytearray(cfg)
        struct.pack_into('<I', old, 60, 1)
        bad = N.Block(128)
        bad.put(bytes(old))
        N.need(api.gui('open', renderer.p, bad.p) == 13, 'Original native-only coordinate tag refused')
        config = N.Block(128)
        config.put(bytes(cfg))
        N.need(api.gui('open', renderer.p, config.p) == 0, 'Real coordinate-adapted shader pipeline')
        result = api.gui('draw', renderer.p)
        for _ in range(3):
            if result != 1460:
                break
            result = api.gui('resume', renderer.p)
        N.need(result == 0, 'Real three-draw frame completed once')
        output = N.Block(64, False)
        N.need(api.gui('read', renderer.p, output.p, 64) == 0, 'Real coherent own-image GPU readback')
        output.guards()
        actual, expected = output.bytes(), reference(items, width, height, clear)
        maximum = max(abs(a-b) for a, b in zip(actual, expected))
        N.need(maximum <= 1, 'All RGBA pixels match independent GL-volume/top-row reference')
        N.need(before == [p.bytes() for p in packets], 'All Ready snapshots remain immutable')
        N.need(api.gui('close', renderer.p) == 0, 'Real renderer resources and exact leases retired')
        for o in owners:
            N.need(api.own('close', o.p) == 0, 'Real upload lease release')
        return dict(verified=True, original_clip_Z=depths, width=width, height=height,
            actual_pixels_hex=actual.hex(), expected_pixels_hex=expected.hex(),
            maximum_byte_difference=maximum, tolerance=1, actual_draw_commands=3,
            original_GUI_shader_with_explicit_depth_epilogue=True, fragment_module_unchanged=True,
            full_target_negative_viewport=True, explicit_full_scissor=True, cull_disabled=True,
            current_original_Java_call_or_projection_observed=False, presented_GUI_pixels=False)
    finally:
        if initialized:
            status = N.Block(128)
            N.need(api.gui('status', renderer.p, status.p, 128) == 0, 'Cleanup observes public renderer status')
            if struct.unpack_from('<I', status.bytes(), 12)[0] == 3:
                N.need(api.gui('abort', renderer.p) == 0, 'Settle own exact pending frame')
            N.need(api.gui('close', renderer.p) == 0, 'Retry-safe renderer cleanup')
        for o in owners:
            N.need(api.own('close', o.p) == 0, 'Finally releases all exact upload owners')
        session.close()


def main(args):
    N.need(args.execute_root_native, 'Root-only explicit real GPU execution flag required')
    out = args.output.resolve()
    N.need(not out.exists() and out.is_relative_to(ROOT/'.boom'), 'Fresh ignored Native output')
    out.mkdir(parents=True)
    machine_ref, review_ref = S.artifact(args.machine), S.artifact(args.review)
    machine, review = S.read(machine_ref), S.read(review_ref)
    N.need(machine['verified'] and machine['inputs_before_after_equal'] and
        machine['complete_COFF_pair_equal'] and review['verified'] and not review.get('findings'),
        'Actual machine and independent Source/PE admission')
    N.need(review['Source_machine_actual_PE_admissible'] and review['machine'] == machine_ref
        and review['actual_DLL'] == machine['DLL'] and review['inputs_before_after_equal'],
        'Independent admission is bound to this exact machine and DLL')
    refs = [machine_ref, review_ref, machine['DLL'], *machine['inputs'],
        S.artifact(__file__), S.artifact(L.__file__), S.artifact(N.__file__)]
    for r in refs: S.checked(r)
    try:
        api = L.Api(S.checked(machine['DLL']))
        cases = [run_case(api, d) for d in ([-0.6, -0.2, -0.8], [-1.25, 0.25, 1.25], [-1.25, 1.25, -0.8])]
        for r in refs: S.checked(r)
        S.save(out/'verification.json', dict(verified=True, cases=cases, real_GPU_cases=3,
            actual_draw_commands=9, actual_pixel_bytes=192, inputs=refs,
            inputs_before_after_equal=True, all_cleanup_passed=True,
            original_Java_adapter=False, general_coordinate_or_GUI_equivalence=False,
            full_game_ready=False))
    except BaseException as error:
        S.save(out/'first-failure.json', dict(error=repr(error), traceback=traceback.format_exc()))
        raise
    print(json.dumps(S.artifact(out/'verification.json')), flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--machine', type=Path, default=ROOT/'.boom/vulkan-gui-coordinate-v707-a/machine-a/verification.json')
    p.add_argument('--review', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--execute-root-native', action='store_true')
    main(p.parse_args())
