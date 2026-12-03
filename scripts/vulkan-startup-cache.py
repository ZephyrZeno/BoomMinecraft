"""Automatic launch-stage compilation and verified reuse of original UI SPIR-V.

This is build tooling. It does not execute game code or a renderer. Published
cache entries are immutable; only their small per-key index is replaced.
"""
import argparse
from contextlib import contextmanager
import errno
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import uuid

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('startup_vulkan_shader_builder',
    ROOT / 'scripts/vulkan-ui-shader-build.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
S, F = B.S, B.F
SCHEMA = 'vulkan_startup_shader_cache_v1'


def ignored_path(path):
    result = Path(path).resolve()
    S.check(any(result.is_relative_to(ROOT / name) for name in ('.boom', 'target', 'dist')),
        'Startup outputs must stay inside project ignored directories')
    return result


def build_key(model, compiler):
    # Exact existing builder key; no older receipts or build schemas are edited.
    return S.canonical(dict(Source_cache_key=model['cache_key'],
        compiler=S.artifact(compiler), validator=None, builder=S.artifact(B.__file__),
        reflection_API=S.artifact(F.__file__), target_env='vulkan1.2',
        flags=['-V', '--spirv-val', '-e', 'main'],
        original_source_all_functions_preserved=True))


def key_for(model, compiler, inputs):
    return S.canonical(dict(schema=SCHEMA, shader_build_key=build_key(model, compiler),
        inputs=inputs, profile='original-seven-ui-no-coordinate-admission',
        target_env='vulkan1.2'))


def slot_for(cache_root, key):
    # Keep native shader compiler filenames below legacy Win32 path limits.
    # The complete 256-bit key is checked in the index and every receipt.
    return Path(cache_root) / key[:32]


def current_inputs(client_lock, source_subset, compiler, resource_epoch):
    resources, classes, context, direct = S.load_inputs(client_lock, source_subset)
    model = S.project(resources, classes, context, resource_epoch=resource_epoch)
    paths = [__file__, B.__file__, S.__file__, F.__file__,
        ROOT / 'scripts/verify-translation-ir.py', compiler]
    inputs = direct + [S.artifact(path) for path in paths]
    for ref in inputs:
        S.checked(ref)
    return model, inputs


def validate_manifest(ref, model, inputs, compiler, slot):
    path = S.checked(ref).resolve()
    S.check(path.is_relative_to(slot), 'Cache manifest must belong to its exact key directory')
    built = S.unique_json(path.read_bytes())
    S.check(built['schema'] == 'vulkan_original_seven_UI_shader_build_v1'
        and built['verified'] is True and built['profile'] == S.PROFILE,
        'Exact verified original UI shader build required')
    S.check(built['cache_key'] == build_key(model, compiler)
        and built['compiler_invocations'] == 28
        and built['validator_invocations'] == 0
        and built['independent_SPIRV_validation'] is False,
        'Current compiler, options and validator identity required')
    for flag in ('complete_actual_canonical_SPIRV_equal', 'all14_stage_interfaces_closed',
                 'main_and_all_include_function_tokens_preserved',
                 'integrated_glslang_SPIRV_Tools_validation', 'inputs_before_after_equal'):
        S.check(built[flag] is True, 'Complete shader build contract: ' + flag)
    for flag in ('startup_automatic_integration', 'Vulkan_pipeline_or_draw_executed',
                 'original_Java_adapter', 'original_GUI_equivalence', 'full_game_ready'):
        S.check(built[flag] is False, 'Shader receipt must preserve its actual verification scope')
    for direct in built['inputs']:
        S.checked(direct)
    proof, replay, _ = B.source_inputs(S.checked(built['source_verification']))
    S.check(replay == model and built['source_model'] == proof['source_model'],
        'Complete current original Class, resources and generated source replay')
    S.check(proof['inputs'][:2] == inputs[:2], 'Exact current client lock and Source domain')
    expected = {(program, stage) for program in S.PROGRAMS for stage in ('vertex', 'fragment')}
    S.check(len(built['units']) == 14
        and {(row['program'], row['stage']) for row in built['units']} == expected,
        'Exactly fourteen unique original stages')
    for row in built['units']:
        program, stage = row['program'], row['stage']
        p = model['programs'][program]
        S.check(S.checked(row['source']).read_text() == p['stages'][stage]['source'],
            'Complete emitted GLSL equals current original Source projection')
        actual = S.checked(row['SPIRV'])
        canonical = S.checked(row['canonical_SPIRV'])
        S.check(actual.resolve().is_relative_to(slot) and canonical.resolve().is_relative_to(slot),
            'Both shader module objects must belong to the current key')
        raw = actual.read_bytes()
        S.check(raw == canonical.read_bytes(), 'Whole actual/canonical SPIR-V equality')
        reflected = json.loads(json.dumps(F.reflect_spirv(raw, stage, p)))
        S.check(reflected == row['reflection'],
            'Complete SPIR-V structure and original interface replay')
        S.check(row['integrated_glslang_SPIRV_Tools_validation'] is True
            and row['independent_SPIRV_validation'] is False,
            'Per-stage compiler validation provenance')
    for direct in inputs:
        S.checked(direct)
    return ref


def atomic_index(path, value):
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    with temporary.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def lock_file(stream, acquire):
    stream.seek(0)
    if os.name == 'nt':
        import msvcrt
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK if acquire else msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB if acquire else fcntl.LOCK_UN)


@contextmanager
def cache_lock(path):
    # Keep the same zero-byte file: unlinking a lock can split waiters across
    # different file objects. OS ownership ends even after forced process exit.
    # Windows permits locking a byte beyond EOF; no nonce write can fill a disk.
    with path.open('a+b') as stream:
        acquired = False
        deadline = time.monotonic() + 30
        try:
            while not acquired:
                try:
                    lock_file(stream, True)
                    acquired = True
                except OSError as error:
                    if error.errno not in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
                        raise
                    S.check(time.monotonic() < deadline,
                        'Another launch holds this shader key; timed out without changing its lock')
                    time.sleep(0.1)
            yield
        finally:
            if acquired:
                lock_file(stream, False)


def prepare(client_lock, source_subset, compiler, cache_root, receipt,
            resource_epoch='original-pack'):
    compiler = Path(compiler).resolve()
    cache_root, receipt = ignored_path(cache_root), ignored_path(receipt)
    S.check(compiler.is_file() and not receipt.exists(),
        'Installed local shader compiler and fresh startup receipt required')
    model, inputs = current_inputs(client_lock, source_subset, compiler, resource_epoch)
    key = key_for(model, compiler, inputs)
    slot = slot_for(cache_root, key)
    slot.mkdir(parents=True, exist_ok=True)
    receipt.parent.mkdir(parents=True, exist_ok=True)
    S.check(not receipt.is_relative_to(slot), 'Startup receipt must be outside the immutable key slot')
    with cache_lock(slot / '.lock'):
        index_path = slot / 'index.json'
        rejected = None
        manifest = None
        if index_path.is_file():
            try:
                index = S.unique_json(index_path.read_bytes())
                S.check(index['schema'] == SCHEMA and index['cache_key'] == key,
                    'Exact startup cache index identity')
                manifest = validate_manifest(index['manifest'], model, inputs, compiler, slot)
            except (ValueError, KeyError, TypeError, OSError, AssertionError) as error:
                # Preserve the damaged immutable generation. A fresh generation
                # is compiled and published only after full verification.
                rejected = dict(index=S.artifact(index_path), reason=type(error).__name__)
                manifest = None
        hit = manifest is not None
        if not hit:
            output = slot / ('build-' + uuid.uuid4().hex[:12])
            if os.name == 'nt':
                longest = max(len(str(output / ('canonical-' + name + '-fragment')
                    / (name + '.frag')).encode('utf-16-le')) // 2 for name in S.PROGRAMS)
                S.check(longest < 260, 'Vulkan shader cache root is too long for the native compiler')
            manifest = B.build(output=output, compiler=compiler,
                client_lock=client_lock, source_subset=source_subset,
                resource_epoch=resource_epoch)
            validate_manifest(manifest, model, inputs, compiler, slot)
            atomic_index(index_path, dict(schema=SCHEMA, cache_key=key, manifest=manifest))
        # Check the published index again, including after a fresh build.
        published = S.unique_json(index_path.read_bytes())
        S.check(published['cache_key'] == key and published['manifest'] == manifest,
            'Published cache index changed before startup receipt')
        validate_manifest(manifest, model, inputs, compiler, slot)
        result = dict(schema=SCHEMA, verified=True, graphics_backend='own-assembly-vulkan',
            status='hit' if hit else 'built', cache_key=key, manifest=manifest,
            compiler_invocations_this_launch=0 if hit else 28, shader_modules=14,
            original_inputs_replayed=True, all_module_hashes_and_interfaces_checked=True,
            cache_index=S.artifact(index_path), rejected_cache=rejected,
            inputs=inputs, inputs_before_after_equal=True,
            shader_math_coordinate_profile='original-unchanged',
            coordinate_pipeline_admitted=False, original_Java_adapter=False,
            GPU_executed=False, game_executed=False, full_game_ready=False)
        S.save(receipt, result)
        return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('client-lock', 'source-subset', 'compiler', 'cache-root', 'receipt'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--resource-epoch', default='original-pack')
    print(json.dumps(prepare(**vars(parser.parse_args()))))
