"""Bind the original641 blit program to an independent ASM644 renderer child.

Generated asset/SPIR-V bytes stay in ignored build outputs. This finite native
component is not an original Java render-call adapter or game-frame receipt.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import struct
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
KERNEL = ROOT / 'native/providers/vulkan_blit_screen.asm.inc'
POOL = 'boom_vulkan_blit_screen_pool'
OPERATIONS = ('init', 'open', 'draw', 'resume', 'abort', 'read', 'close', 'status')
EXPORTS = {'boom_vulkan_blit_screen_' + n for n in OPERATIONS} | {POOL}
IMPORTS = {'GetCurrentThreadId'} | {'boom_vulkan_frame_owner_' + n for n in ('status', 'child_acquire', 'child_release', 'begin', 'end', 'abort')}
ABI = dict(version=1, owner_bytes=4096, pool_bytes=128, config_bytes=64, status_bytes=128,
           snapshot_offset=1024, frame_offset=1792, lower_status_offset=1920,
           finite_state_flags=0x7F, sampler_profile=1, texture_format=37, vertex_stride=12,
           index_count=6, color_write_mask=7, negative_height_viewport=True,
           managed_oops=False, original_Java_adapter=False, full_game_ready=False)


def check(value, message):
    if not value:
        raise ValueError(message)


def module(name, path):
    s = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(s)
    s.loader.exec_module(m)
    return m


def artifact(path):
    p = Path(path).resolve()
    b = p.read_bytes()
    return dict(path=str(p), digest=dict(size=len(b), sha256=hashlib.sha256(b).hexdigest()))


def checked(ref):
    check(artifact(ref['path']) == ref, 'Input changed: ' + ref['path'])
    return Path(ref['path'])


def save(path, value):
    with Path(path).open('x', encoding='utf-8', newline='\n') as f:
        f.write(value if isinstance(value, str) else json.dumps(value, indent=2) + '\n')
    return artifact(path)


def project(manifest, model, vertex, fragment):
    """The exact original draw contract, source model and both modules agree."""
    SH = module('original_blit_shader_source', ROOT / 'scripts/vulkan-shader-source.py')
    check(manifest.get('verified') is True and manifest.get('profile') == SH.PROFILE and
          manifest.get('complete_actual_canonical_SPIRV_equal') is True and manifest.get('main_tokens_preserved') is True and
          manifest.get('integrated_glslang_SPIRV_Tools_validation') is True, 'Validated original blit manifest required')
    check(model['schema'] == 'vulkan_original_shader_source_v1' and model['profile'] == SH.PROFILE and
          model['original_program'] == 'blit_screen' and model['main_arithmetic_token_equal'] is True, 'Original shader source model required')
    draw = model['draw']
    check(draw['schema'] == 'original_blit_draw_contract_v1' and draw['descriptor'] == '(IIZ)V' and
          draw['vertices'] == [[0., 0., 0.], [1., 0., 0.], [1., 1., 0.], [0., 1., 0.]] and
          draw['indices'] == [0, 1, 2, 2, 3, 0] and draw['stride'] == 12, 'Original four POSITION and six-index contract changed')
    check(model['descriptors'] == [dict(set=0, binding=0, name='DiffuseSampler', kind='combined_image_sampler', stages=['fragment'])] and
          model['uniforms'] == model['push_constants'] == [] and model['target_env'] == 'vulkan1.2', 'Finite original descriptor interface changed')
    check(model['vertex_attributes'] == [dict(location=0, binding=0, offset=0, format='VK_FORMAT_R32G32B32_SFLOAT', stride=12)], 'Original vertex attribute contract changed')
    units = {r['stage']: r for r in manifest['units']}
    check(set(units) == {'vertex', 'fragment'} and len(manifest['units']) == 2, 'Exactly two original shader stages required')
    for stage, raw in (('vertex', vertex), ('fragment', fragment)):
        check(type(raw) is bytes and len(raw) % 4 == 0 and len(raw) >= 20 and len(raw) <= 65536, 'Bounded original SPIR-V required')
        digest = dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
        check(digest == units[stage]['SPIRV']['digest'] == units[stage]['canonical_SPIRV']['digest'], 'Original/canonical shader identity changed')
        reflection = json.loads(json.dumps(SH.reflect_spirv(raw, stage)))
        check(reflection == units[stage]['reflection'], 'Closed original shader reflection changed')
    source_identity = hashlib.sha256(json.dumps(model, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return dict(schema='ASM_original_blit_screen_child_source_v1', profile=SH.PROFILE, abi=ABI,
                source_identity=source_identity, original_draw=draw, original_shader_model=model,
                module_digests={stage: units[stage]['SPIRV']['digest'] for stage in ('vertex', 'fragment')},
                vertex_SPIRV_hex=vertex.hex(), fragment_SPIRV_hex=fragment.hex(),
                vertices=draw['vertices'], indices=draw['indices'], texture_format='RGBA8_UNORM',
                supported_state='explicit initialized destination,LOAD,RGB-only,no blend/depth,nearest/clamp/mip0',
                source_row0='original GL logical bottom', host_readback_row0='Vulkan image top; source Y reversed',
                shader_Y_changed=False, original_Java_draw=False, full_game_ready=False)


def validate_model(model):
    check(model['schema'] == 'ASM_original_blit_screen_child_source_v1' and model['abi'] == ABI and
          model['vertices'] == [[0., 0., 0.], [1., 0., 0.], [1., 1., 0.], [0., 1., 0.]] and
          model['indices'] == [0, 1, 2, 2, 3, 0], 'Finite blit source model changed')
    original = model['original_shader_model']
    check(model['original_draw'] == original['draw'] and model['source_identity'] ==
          hashlib.sha256(json.dumps(original, sort_keys=True, separators=(',', ':')).encode()).hexdigest(), 'Original model/source identity changed')
    SH = module('blit_model_closed_shader_interface', ROOT / 'scripts/vulkan-shader-source.py')
    check(model['profile'] == original['profile'] == SH.PROFILE, 'Original source profile changed')
    for stage in ('vertex', 'fragment'):
        raw = bytes.fromhex(model[stage + '_SPIRV_hex'])
        check(len(raw) <= 65536 and len(raw) >= 20 and len(raw) % 4 == 0 and
              dict(size=len(raw), sha256=hashlib.sha256(raw).hexdigest()) == model['module_digests'][stage], 'Original module identity changed')
        SH.reflect_spirv(raw, stage)
    return model


def data_assembly(model):
    validate_model(model)
    out = '.const\nALIGN 8\nPUBLIC ' + POOL + '\n' + POOL + ' LABEL BYTE\n'
    out += ' DWORD 050534C42h,1,128,1\n QWORD bls_vertex_spv\n QWORD ' + str(len(bytes.fromhex(model['vertex_SPIRV_hex']))) + '\n'
    out += ' QWORD bls_fragment_spv\n QWORD ' + str(len(bytes.fromhex(model['fragment_SPIRV_hex']))) + '\n'
    out += ' QWORD bls_vertices,bls_indices\n DWORD 4,12,6,0,07Fh,1,37,0\n BYTE ' + ','.join(str(n) for n in bytes.fromhex(model['source_identity'])) + '\n'
    for stage in ('vertex', 'fragment'):
        raw = bytes.fromhex(model[stage + '_SPIRV_hex'])
        check(len(raw) % 4 == 0 and len(raw) >= 20, 'SPIR-V word span required')
        out += 'ALIGN 4\nbls_' + stage + '_spv LABEL DWORD\n'
        words = struct.unpack('<' + 'I' * (len(raw) // 4), raw)
        for i in range(0, len(words), 8):
            out += ' DWORD ' + ','.join('0' + format(w, 'X') + 'h' for w in words[i:i+8]) + '\n'
    out += 'ALIGN 4\nbls_vertices REAL4 ' + ','.join(format(x, '.1f') for row in model['vertices'] for x in row) + '\n'
    out += 'ALIGN 2\nbls_indices WORD ' + ','.join(map(str, model['indices'])) + '\n'
    return out


def assembly(model, kernel=None):
    text = KERNEL.read_text() if kernel is None else kernel
    check(type(text) is str and text.endswith('\n') and '\r' not in text and
          not any(x.strip().upper() == 'END' for x in text.splitlines()), 'Normalized fragment must not close wrapper')
    return 'option casemap:none\n' + text + '\n' + data_assembly(model) + '\nEND\n'


def build(output, *, shader_manifest, lower_candidate, lower_verification):
    B = module('blit_verified_frame_build', ROOT / 'scripts/vulkan-frame-owner-source.py')
    V = module('blit_existing_tools', ROOT / 'scripts/vulkan-render-owner-source.py')
    reader = module('blit_complete_COFF', ROOT / 'scripts/jimage-owner-candidate.py')
    out = Path(output).resolve()
    check(any(out.is_relative_to(ROOT / n) for n in ('.boom', 'dist')) and not out.exists(), 'Fresh ignored project output required')
    lc = json.loads(Path(lower_candidate).read_text())
    lv = json.loads(Path(lower_verification).read_text())
    check(lv['verified'] and lv['complete_COFF_equal'] and lv['complete_PE_byte_equal'] and lv['candidate'] == artifact(lower_candidate) and
          lc['abi'] == B.ABI and lc['old635_Vulkan_object_linked'] is False, 'Exact admitted ABI2 frame lower required')
    for r in lc['inputs']:
        checked(r)
    for u in lc['units']:
        for k in ('assembly', 'object', 'canonical_assembly', 'canonical_object'):
            checked(u[k])
    m = json.loads(Path(shader_manifest).read_text())
    source = json.loads(checked(m['source_model']).read_text())
    for r in m['inputs']:
        checked(r)
    raw = {}
    for u in m['units']:
        raw[u['stage']] = checked(u['SPIRV']).read_bytes()
        check(raw[u['stage']] == checked(u['canonical_SPIRV']).read_bytes(), 'Whole original shader actual/canonical bytes changed')
    model = project(m, source, raw['vertex'], raw['fragment'])
    libs = [V.SDK / (n + '.lib') for n in ('kernel32', 'user32')]
    inputs = [artifact(p) for p in (__file__, KERNEL, ROOT / 'scripts/vulkan-shader-source.py', B.__file__, reader.__file__, shader_manifest,
                                  lower_candidate, lower_verification, V.TOOLS / 'ml64.exe', V.TOOLS / 'link.exe', *libs)] + m['inputs']
    out.mkdir(parents=True)
    started = time.monotonic()
    try:
        model_ref = save(out / 'source-model.json', model)
        text = assembly(model)
        pairs, rows, images = [], [], []
        for mode in ('actual', 'canonical'):
            p = out / mode
            p.mkdir()
            a, o, image = p / 'blit-screen.asm', p / 'blit-screen.obj', p / 'blit-screen.dll'
            save(a, text)
            V.execute([V.TOOLS / 'ml64.exe', '/nologo', '/c', '/Fo' + str(o), a], p / 'assembler.log')
            cf = reader.normalized_coff(o)
            check(set(cf['exports']) == EXPORTS and set(cf['imports']) == IMPORTS, 'Exact blit public/foreign symbols differ')
            check(all(not r['size'] for n, r in cf['sections'].items() if n in ('.data', '.bss')), 'Renderer may not add mutable module globals')
            pairs.append(cf)
            key = 'object' if mode == 'actual' else 'canonical_object'
            exports = EXPORTS | B.EXPORTS | (B.LEGACY_EXPORTS if lc['legacy_signature_bridge'] else set())
            V.execute([V.TOOLS / 'link.exe', '/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/NODEFAULTLIB', '/INCREMENTAL:NO', '/DYNAMICBASE', '/NXCOMPAT',
                       '/BREPRO', '/OUT:' + str(image), o, *[u[key]['path'] for u in lc['units']], *libs,
                       *['/EXPORT:' + n for n in sorted(exports)]], p / 'linker.log')
            rows.append(dict(assembly=artifact(a), object=artifact(o)))
            images.append(artifact(image))
        check(pairs[0] == pairs[1] and checked(images[0]).read_bytes() == checked(images[1]).read_bytes(), 'Whole blit COFF/PE pair differs')
        for r in inputs:
            checked(r)
        unit = dict(role='original-blit-screen-renderer-child', **rows[0], canonical_assembly=rows[1]['assembly'], canonical_object=rows[1]['object'],
                    exports=sorted(EXPORTS), imports=sorted(IMPORTS))
        candidate = save(out / 'candidate.json', dict(schema='ASM_original_blit_screen_child_candidate_v1', abi=ABI, source_model=model_ref,
            units=[unit], lower_candidate=artifact(lower_candidate), lower_verification=artifact(lower_verification), lower_units=lc['units'],
            shader_manifest=artifact(shader_manifest), inputs=inputs, actual_image=images[0], canonical_image=images[1],
            original_SPIRV_bytes_unchanged=True, original_quad_indices_stride_preserved=True, opaque_lower_fields_accessed=False,
            native_executed=False, original_Java_adapter=False, full_game_ready=False))
        verification = save(out / 'verification.json', dict(verified=True, candidate=candidate, complete_COFF_equal=True, complete_PE_byte_equal=True,
            inputs_before_after_equal=True, source_model=model_ref, elapsed_seconds=time.monotonic()-started, native_scope_separate=True))
        return dict(candidate=candidate, verification=verification)
    except BaseException as e:
        save(out / 'first-failure.json', dict(error=repr(e), traceback=traceback.format_exc(), inputs=inputs))
        raise


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    for name in ('output', 'shader-manifest', 'lower-candidate', 'lower-verification'):
        p.add_argument('--' + name, type=Path, required=True)
    print(json.dumps(build(**vars(p.parse_args()))))
