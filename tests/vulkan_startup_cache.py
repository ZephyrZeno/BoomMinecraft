"""Real shader-cache lifecycle tests; no Java, native renderer or desktop use."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
import importlib.util
import json
from pathlib import Path
import sys
import subprocess
import threading
import time
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('test_vulkan_startup_cache',
    ROOT / 'scripts/vulkan-startup-cache.py')
C = importlib.util.module_from_spec(spec)
spec.loader.exec_module(C)
S = C.S


def require(value, message):
    if not value:
        raise AssertionError(message)


def rejects(action, message):
    try:
        action()
    except (ValueError, AssertionError, KeyError, TypeError, OSError, RuntimeError):
        return
    raise AssertionError(message)


def run(client_lock, compiler, output):
    output = C.ignored_path(output)
    require(not output.exists(), 'Fresh ignored test output')
    output.mkdir(parents=True)
    domain = ROOT / 'native-config/client-vulkan-source-domain.json'
    compiler = Path(compiler).resolve()
    model, inputs = C.current_inputs(client_lock, domain, compiler, 'original-pack')
    key = C.key_for(model, compiler, inputs)
    cache = output / 'cache'
    calls = []
    groups = []

    def prepare(cache_dir, name, subset=domain):
        result = C.prepare(client_lock, subset, compiler, cache_dir, output / (name + '.json'))
        require(result['full_game_ready'] is False and result['GPU_executed'] is False
            and result['original_Java_adapter'] is False and result['game_executed'] is False,
            'Build result must not claim game, GPU or original draw execution')
        calls.append(result)
        return result

    built = prepare(cache, 'built')
    require(built['status'] == 'built' and built['compiler_invocations_this_launch'] == 28
        and built['shader_modules'] == 14, 'Real first launch must compile all fourteen stage pairs')
    with mock.patch.object(C.B, 'build', side_effect=AssertionError('Cache hit tried to compile')):
        hit = prepare(cache, 'hit')
    require(hit['status'] == 'hit' and hit['compiler_invocations_this_launch'] == 0
        and hit['manifest'] == built['manifest'] and hit['cache_index'] == built['cache_index'],
        'Verified repeat launch must reuse immutable modules without any builder call')
    groups.append('first-preparation-28-real-compiles-and-hit-full-replay-zero-builds')

    # Damage a generated module owned by this test, preserving its old index.
    manifest = S.unique_json(S.checked(built['manifest']).read_bytes())
    damaged = Path(manifest['units'][0]['SPIRV']['path'])
    bad = bytearray(damaged.read_bytes())
    bad[0] ^= 1
    damaged.write_bytes(bad)
    rebuilt = prepare(cache, 'rebuilt')
    require(rebuilt['status'] == 'built' and rebuilt['rejected_cache'] is not None
        and rebuilt['manifest'] != built['manifest'] and damaged.read_bytes() == bad,
        'Damaged cache must be retained and replaced by a fully verified fresh generation')
    with mock.patch.object(C.B, 'build', side_effect=AssertionError('Rebuilt cache missed')):
        require(prepare(cache, 'rebuilt-hit')['status'] == 'hit', 'Rebuilt generation must be reusable')
    groups.append('corrupt-SPIRV-preserved-rejected-rebuilt-28-and-reused')

    # Re-hash controlled manifest mutations to test contract checks beyond a
    # missing-file or stale-checksum rejection. Original source files stay intact.
    good = S.unique_json(S.checked(rebuilt['manifest']).read_bytes())
    slot = C.slot_for(cache, key)
    mutations = []
    for field, value in (('cache_key', '0' * 64), ('compiler_invocations', 27),
                         ('startup_automatic_integration', True), ('full_game_ready', True),
                         ('original_Java_adapter', True), ('all14_stage_interfaces_closed', False)):
        changed = copy.deepcopy(good)
        changed[field] = value
        mutations.append((field, changed))
    changed = copy.deepcopy(good)
    changed['units'][0] = copy.deepcopy(changed['units'][1])
    mutations.append(('duplicate-stage', changed))
    changed = copy.deepcopy(good)
    changed['units'][0]['reflection']['bound'] += 1
    mutations.append(('reflection', changed))
    changed = copy.deepcopy(good)
    changed['source_model'] = dict(changed['source_model'], digest=dict(size=1, sha256='0' * 64))
    mutations.append(('source-model', changed))
    for name, changed in mutations:
        ref = S.save(slot / ('rejected-manifest-' + name + '.json'), changed)
        rejects(lambda: C.validate_manifest(ref, model, inputs, compiler, slot),
            'Re-hashed invalid cached manifest accepted: ' + name)
    groups.append('nine-rehashed-stage-interface-source-and-scope-mutations-refused')

    bad_domain = S.unique_json(domain.read_bytes())
    bad_domain['namespace']['type_capacity'] += 1
    bad_domain_ref = S.save(output / 'bad-domain.json', bad_domain)
    forbidden = output / 'bad-source-cache'
    rejects(lambda: C.prepare(client_lock, bad_domain_ref['path'], compiler, forbidden,
        output / 'bad-source-receipt.json'), 'Changed client namespace accepted')
    require(not forbidden.exists() and not (output / 'bad-source-receipt.json').exists(),
        'Rejected original namespace must not start compilation or publish output')
    other = copy.deepcopy(model)
    other['cache_key'] = '0' * 64
    require(C.key_for(other, compiler, inputs) != key, 'Original resource/profile key must invalidate cache')
    altered = copy.deepcopy(inputs)
    altered[-1]['digest']['sha256'] = '0' * 64
    require(C.key_for(model, compiler, altered) != key, 'Changed direct tool identity must invalidate cache')
    groups.append('original-namespace-rejected-before-output-and-input-key-invalidation')

    failed_cache = output / 'failed-cache'
    with mock.patch.object(C.B, 'execute', side_effect=RuntimeError('Controlled compiler failure')):
        rejects(lambda: C.prepare(client_lock, domain, compiler, failed_cache,
            output / 'failed-receipt.json'), 'Failed compiler unexpectedly published')
    require(not (C.slot_for(failed_cache, key) / 'index.json').exists()
        and not (output / 'failed-receipt.json').exists()
        and len(list(failed_cache.glob('*/build-*/first-failure.json'))) == 1,
        'Failed compilation must preserve failure evidence, release own lock and publish no index')
    groups.append('controlled-compile-failure-no-index-no-receipt-own-lock-released')

    for phase in ('create', 'acquire'):
        failed_lock_cache = output / ('failed-lock-' + phase)
        original_open = Path.open
        def fail_open(path, mode='r', *args, **kwargs):
            if path.name == '.lock' and mode == 'a+b':
                raise OSError(28, 'Controlled disk-full lock creation')
            return original_open(path, mode, *args, **kwargs)
        patcher = (mock.patch.object(Path, 'open', fail_open) if phase == 'create' else
            mock.patch.object(C, 'lock_file', side_effect=OSError(5, 'Controlled OS lock failure')))
        with patcher:
            rejects(lambda: C.prepare(client_lock, domain, compiler, failed_lock_cache,
                output / ('failed-lock-' + phase + '-receipt.json')),
                'Lock create/acquire failure was ignored')
        failed_lock_slot = C.slot_for(failed_lock_cache, key)
        require(not (failed_lock_slot / 'index.json').exists()
            and not list(failed_lock_slot.glob('build-*')),
            'Lock creation/acquisition failure must not start compilation')
        # Empty persistent lock files never constitute ownership by themselves.
        with C.cache_lock(failed_lock_slot / '.lock'):
            pass
    groups.append('disk-full-lock-create-and-OS-acquire-failures-no-partial-build-or-stale-owner')

    concurrent_cache = output / 'concurrent-cache'
    count = 0
    count_lock = threading.Lock()
    execute = C.B.execute
    def counted(*args, **kwargs):
        nonlocal count
        with count_lock:
            count += 1
        return execute(*args, **kwargs)
    with mock.patch.object(C.B, 'execute', side_effect=counted):
        with ThreadPoolExecutor(max_workers=2) as workers:
            futures = [workers.submit(prepare, concurrent_cache, 'concurrent-' + str(i)) for i in range(2)]
            concurrent = [future.result(timeout=45) for future in futures]
    require(sorted(row['status'] for row in concurrent) == ['built', 'hit'] and count == 28
        and concurrent[0]['manifest'] == concurrent[1]['manifest'],
        'Concurrent launches must serialize one complete real build and share its immutable result')
    groups.append('two-concurrent-preparations-one-28-compile-build-and-one-verified-hit')

    held_lock = slot / '.lock'
    ready = output / 'foreign-lock-ready.txt'
    code = ('import importlib.util,sys,time; from pathlib import Path; '
        's=importlib.util.spec_from_file_location("lock_child",sys.argv[1]); '
        'm=importlib.util.module_from_spec(s); s.loader.exec_module(m); '
        'lease=m.cache_lock(Path(sys.argv[2])); lease.__enter__(); '
        'Path(sys.argv[3]).write_text("ready"); time.sleep(30)')
    child = subprocess.Popen([sys.executable, '-B', '-I', '-c', code, str(Path(C.__file__)),
        str(held_lock), str(ready)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    try:
        deadline = time.monotonic() + 10
        while not ready.is_file():
            require(child.poll() is None and time.monotonic() < deadline,
                'Test child failed to acquire its real OS lock')
            time.sleep(0.05)
        index_before = (slot / 'index.json').read_bytes()
        with mock.patch.object(C.time, 'monotonic', side_effect=[0, 31]):
            rejects(lambda: C.prepare(client_lock, domain, compiler, cache,
                output / 'held-receipt.json'), 'Foreign OS lock was ignored')
        require(child.poll() is None and (slot / 'index.json').read_bytes() == index_before,
            'Timeout must preserve a live owner and its complete index')
    finally:
        if child.poll() is None:
            child.terminate()
        child.communicate(timeout=10)
    with mock.patch.object(C.B, 'build', side_effect=AssertionError('Crash recovery tried to compile')):
        require(prepare(cache, 'after-owner-termination')['status'] == 'hit',
            'OS must release ownership after forced process exit without deleting a lock file')
    groups.append('foreign-OS-lock-timeout-and-forced-process-exit-recovery-with-zero-compiles')

    for ref in inputs:
        S.checked(ref)
    result = dict(verified=True, groups=groups, group_count=len(groups),
        source_inputs=inputs, actual_compiler_invocations=84,
        cached_preparations=calls, rehashed_manifest_rejections=len(mutations),
        cache_race_is_build_tooling_only=True, original_inputs_unchanged=True,
        Java_executed=False, GPU_executed=False, full_game_ready=False)
    S.save(output / 'verification.json', result)
    return dict(verified=True, group_count=len(groups), actual_compiler_invocations=84,
        verification=S.artifact(output / 'verification.json'), full_game_ready=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('client-lock', 'compiler', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--execute-root-shaders', action='store_true')
    args = parser.parse_args()
    require(args.execute_root_shaders, 'Explicit developer shader-test execution required')
    print(json.dumps(run(args.client_lock, args.compiler, args.output)))
