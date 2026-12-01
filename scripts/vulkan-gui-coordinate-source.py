"""Finite original-GUI clip-depth/viewport adapter; build tooling, never runtime."""
from pathlib import Path
import argparse
import copy
import hashlib
import importlib.util
import json
import subprocess
import sys

sys.dont_write_bytecode = True
ROOT = next(p for p in Path(__file__).resolve().parents if (p/'Cargo.toml').is_file())


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


S = module('coordinate707_gui_source', ROOT/'scripts/vulkan-gui-pipeline-runtime-source.py')
B = module('coordinate707_shader_build', ROOT/'scripts/vulkan-ui-shader-build.py')
F = B.F
PREFIX = 'boom_vulkan_gui_coordinates_'
EXPORTS = {n.replace(S.PREFIX, PREFIX) for n in S.EXPORTS}
IMPORTS = S.IMPORTS
ABI = copy.deepcopy(S.ABI)
ABI.update(coordinate_profile=2, viewport_height_positive=False,
    no_original_coordinate_or_Java_admission=True,
    coordinate_scope='finite full-target GL clip-depth and top-origin viewport; cull disabled')
EPILOGUE = '    gl_Position.z = (gl_Position.z + gl_Position.w) * 0.5;\n'
OLD_VIEWPORT = (' cvtsi2ss xmm0,DWORD PTR [rbx+292]\n'
    ' movss DWORD PTR [rsp+172],xmm0\n')
NEW_VIEWPORT = (' cvtsi2ss xmm0,DWORD PTR [rbx+292]\n'
    ' movss DWORD PTR [rsp+164],xmm0\n'
    ' xorps xmm1,xmm1\n subss xmm1,xmm0\n'
    ' movss DWORD PTR [rsp+172],xmm1\n')
BASE_SOURCE_SHA = 'eb4db6ea2efa202063f07a69e090cf827ad5ee30393d2795f8ff290b2bcf3faa'


def adapt_vertex(source):
    S.need(hashlib.sha256(source.encode()).hexdigest() ==
        'bb79fa37fadea8a332b4492f9024b14e906b7e063e7f1023441578403b862e1f',
        'Exact original-derived GUI GLSL; other programs require separate admission')
    S.need(source.endswith('}\n') and source.count('void main()') == 1,
        'One complete GUI main')
    result = source[:-2] + EPILOGUE + '}\n'
    S.need(result.replace(EPILOGUE, '', 1) == source,
        'Complete original operations preserved before coordinate epilogue')
    return result


def renderer(old, old_pool, new_pool):
    S.need(hashlib.sha256(old.encode()).hexdigest() == BASE_SOURCE_SHA,
        'Exact admitted G renderer source')
    S.audit(old)
    substitutions = [(old_pool, new_pool), (OLD_VIEWPORT, NEW_VIEWPORT),
        (' cmp DWORD PTR [r12+60],1\n', ' cmp DWORD PTR [r12+60],2\n')]
    result = old
    for before, after in substitutions:
        S.need(result.count(before) == 1, 'One exact coordinate composition seam')
        result = result.replace(before, after, 1)
    result = result.replace(S.PREFIX, PREFIX)
    restored = result.replace(PREFIX, S.PREFIX)
    for before, after in reversed(substitutions):
        S.need(restored.count(after) == 1, 'One exact coordinate inverse seam')
        restored = restored.replace(after, before, 1)
    S.need(restored == old, 'All unrelated original renderer code preserved')
    return result


def audit(text):
    S.need(text.count(NEW_VIEWPORT) == 1 and
        text.count(' cmp DWORD PTR [r12+60],2\n') == 1,
        'Exact negative-height viewport and distinct coordinate profile')
    import re
    S.need(set(re.findall(r'^PUBLIC (\w+)$', text, re.M)) == EXPORTS,
        'Distinct closed coordinate owner public exports')
    # The original audit checks unrelated lifetime/ownership and pipeline code.
    restored = text.replace(PREFIX, S.PREFIX).replace(NEW_VIEWPORT, OLD_VIEWPORT, 1)
    restored = restored.replace(' cmp DWORD PTR [r12+60],2\n',
        ' cmp DWORD PTR [r12+60],1\n', 1)
    return S.audit(restored)


def prepare(args):
    out = args.output.resolve()
    S.need(not out.exists() and out.is_relative_to(ROOT/'.boom'), 'Fresh ignored coordinate output')
    out.mkdir(parents=True)
    source_ref, build_ref = S.artifact(args.base_source), S.artifact(args.shader_manifest)
    source, build = S.read(source_ref), S.read(build_ref)
    S.need(source['verified'] and source['inputs_before_after_equal'] and
        source['assembly']['digest']['sha256'] == BASE_SOURCE_SHA,
        'Admitted original-shader G source')
    old_asm = S.checked(source['assembly']).read_text()
    # Recompose the complete base renderer from current formal code and immutable assets.
    header, helpers, _ = S.project(S.OLD.read_text())
    old_pool, _, old_shader_inputs = S.shader_pool(build_ref)
    replay = S.TEMPLATE.read_text()
    for k, v in dict(HEADER=header, RESOURCE_HELPERS=helpers,
        SHADER_POOL=old_pool+S.dispatch(S.OLD.read_text())).items():
        replay = replay.replace('; @'+k+'@', v)
    S.need(replay == old_asm, 'Complete formal renderer replay equality')
    proof, model, direct = B.source_inputs(S.checked(build['source_verification']))
    program = model['programs']['rendertype_gui']
    original_vertex = program['stages']['vertex']['source']
    derived_vertex = adapt_vertex(original_vertex)
    compiler = args.compiler.resolve(strict=True)
    refs = [source_ref, source['assembly'], build_ref, build['source_verification'],
        build['source_model'], *old_shader_inputs, *proof['inputs'],
        *[S.artifact(p) for p in (__file__, S.__file__, S.TEMPLATE, S.OLD,
            B.__file__, B.S.__file__, F.__file__, compiler)], *direct]
    # direct may already be artifact rows; normalize without duplicating identities.
    normalized = {}
    for r in refs:
        r = r if isinstance(r, dict) else S.artifact(r)
        key = r['path'].casefold()
        S.need(key not in normalized or normalized[key] == r, 'Consistent direct identity')
        normalized[key] = r
    refs = list(normalized.values())
    for r in refs: S.checked(r)
    units, plans = [], []
    for mode in ('actual', 'canonical'):
        d = out/mode
        d.mkdir()
        glsl = S.save(d/'rendertype_gui.vert', derived_vertex)
        spv = d/'shader.spv'
        command = [str(compiler), '-V', '--target-env', 'vulkan1.2', '--spirv-val',
            '-S', 'vert', '-e', 'main', '-o', str(spv), glsl['path']]
        plans.append(dict(mode=mode, source=glsl, command=command))
        if args.execute_root_shaders:
            B.execute(command, d/'compiler.log')
            reflection = F.reflect_spirv(spv.read_bytes(), 'vertex', program)
            units.append(dict(SPIRV=S.artifact(spv), source=glsl, reflection=reflection))
    plan = dict(verified=True, plans=plans, inputs=refs, shader_compiles_planned=2,
        reused_fragment=True, GPU_or_Java_executed=False, full_game_ready=False,
        depth_policy='clipZ=(originalClipZ+originalClipW)*0.5; no extension required',
        viewport_policy='x=0,y=H,width=W,height=-H,minDepth=0,maxDepth=1',
        scope='full target viewport/scissor, cull disabled; no general original Java admission')
    S.save(out/'plan.json', plan)
    if not args.execute_root_shaders:
        return S.artifact(out/'plan.json')
    S.need(S.checked(units[0]['SPIRV']).read_bytes() == S.checked(units[1]['SPIRV']).read_bytes()
        and units[0]['reflection'] == units[1]['reflection'], 'Whole paired shader and interface equality')
    fragment = next(u for u in build['units'] if
        (u['program'], u['stage']) == ('rendertype_gui', 'fragment'))
    combined = dict(verified=True, complete_actual_canonical_SPIRV_equal=True,
        units=[dict(program='rendertype_gui', stage='vertex', **units[0],
            canonical_SPIRV=units[1]['SPIRV']), fragment],
        original_build=build_ref, derived_coordinate_epilogue=True,
        original_vertex_operations_preserved=True, compiler_invocations=2,
        unchanged_fragment_not_recompiled=True, inputs_before_after_equal=True)
    combined_ref = S.save(out/'shader-manifest.json', combined)
    new_pool, modules, _ = S.shader_pool(combined_ref)
    asm = renderer(old_asm, old_pool, new_pool)
    checks = audit(asm)
    assembly = S.save(out/'gui-coordinates.asm', asm)
    canonical = S.save(out/'canonical.asm', asm)
    for r in refs: S.checked(r)
    return S.save(out/'verification.json', dict(verified=True, Source_only=True,
        abi=ABI, assembly=assembly, canonical_assembly=canonical,
        shader_manifest=combined_ref, shader_modules=modules,
        base_source=source_ref, UBO_Source=source['UBO_Source'],
        complete_base_renderer_inverse=True, exact_native_profile_tag=2,
        shader_compiler_executed=True, compiler_invocations=2,
        inputs=refs, inputs_before_after_equal=True, Source_checks=checks,
        original_Java_GUI_or_general_GL_coordinate_equivalence=False,
        ML_LINK_Native_GPU_Guest_executed=False, full_game_ready=False))


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base-source', type=Path, default=ROOT/'.boom/vulkan-gui-pipeline-runtime-v691-a/source-g/verification.json')
    p.add_argument('--shader-manifest', type=Path, default=ROOT/'.boom/vulkan-ui-shader-source-v664-a/build-a/manifest.json')
    p.add_argument('--compiler', type=Path, default=Path('D:/Dev/VulkanTools/glslang-16.6.0/bin/glslang.exe'))
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--execute-root-shaders', action='store_true')
    print(json.dumps(prepare(p.parse_args())), flush=True)
