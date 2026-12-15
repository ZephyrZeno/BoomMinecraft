"""Start a verified assembly entry after automatically preparing JDK resources.

This is a development/build command. It requires --development-prefix and its
receipts retain full_game_ready=false until the separate player flow is complete.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import time

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


R = load('stage-jdk-runtime-resources')
HEAP = load('entry-heap-budget-source')
ROUTE = load('original-entry-stop-routing')


def child_environment(run):
    """Use the same private JNA extraction root for launches and observations.

    The caller creates a fresh working directory. Pass the returned mapping
    directly to the child process. Never persist the inherited environment.
    """
    run = R.destination(run)
    R.require(run.is_dir(), 'Expected an existing private entry directory')
    child = os.environ.copy()
    child.update(TMP=str(run), TEMP=str(run), TMPDIR=str(run))
    return child


def entry_progress(pe, reports):
    """Cross-check this launch's optional ABI 14 snapshot without inferring game success."""
    if not pe.get('heap') or not pe.get('server_argv'):
        return None
    files = {Path(ref['path']).name: ref for ref in reports}
    if not {'entry-heap.bin', 'vm-entry-status.bin'} <= files.keys():
        return None
    heap = HEAP.decode(R.checked(files['entry-heap.bin']).read_bytes(), pe['heap']['budget'])
    status = R.checked(files['vm-entry-status.bin']).read_bytes()
    return ROUTE.progress(status, heap, pe['server_argv']['argc'])


def launch(build_ref, pe_ref, owner_ref, output, *, development_prefix=False, timeout=65):
    R.require(type(timeout) is int and 1 <= timeout <= 3600, 'Timeout must be 1..3600 seconds')
    build_ref, pe_ref, owner_ref = map(R.reference, (build_ref, pe_ref, owner_ref))
    build, pe = R.load(build_ref), R.load(pe_ref)
    R.require(build.get('verified') is True and pe.get('verified') is True, 'Verified build and PE required')
    R.require(R.same(pe['actual_build'], build_ref) and R.same(pe['EXE'], build['EXE']), 'PE/build bindings differ')
    R.require(pe.get('complete_named_relocation_closure') is True, 'Complete named relocation closure required')
    R.require(development_prefix, 'This development entry requires explicit --development-prefix')
    ready = False
    output = R.destination(output)
    R.require(not os.path.lexists(output), 'Fresh launch output directory required')
    # Read-only preflight rejects incorrect resources before creating launch data.
    R.inspect(build_ref, owner_ref, output / 'resources')
    executable = R.checked(build['EXE'])
    runtime = R.checked(build['runtime_copy'])
    R.require(executable.suffix.lower() == '.exe' and runtime.parent == executable.parent,
        'Assembly EXE and its runtime must be in the same directory')
    inputs = R.snapshots([build_ref, pe_ref, owner_ref, build['EXE'], build['runtime_copy'], *build['objects'],
        R.artifact(Path(__file__)), R.artifact(Path(HEAP.__file__)), R.artifact(Path(ROUTE.__file__))])
    output.mkdir(parents=True, exist_ok=False)
    R.destination(output)
    resource_receipt = R.prepare(build_ref, owner_ref, output / 'resources')
    R.require(resource_receipt['verified'] and resource_receipt['inputs_before_after_equal'], 'Resource preparation incomplete')
    resource_ref = R.artifact(output / 'resources/receipt.json')
    target_inputs = [row['target'] for row in resource_receipt['resources']]
    R.snapshots(inputs + [resource_ref] + target_inputs)
    run = output / 'run'
    run.mkdir()
    child_env = child_environment(run)
    temp = child_env['TMP']
    command = [str(executable)]
    R.write_json(output / 'intent.json', dict(argv=command, cwd=str(run), timeout_seconds=timeout,
        temporary_directory=temp,
        resource_preparation=resource_ref, preparation_completed_before_process_creation=True,
        scope='development_assembly_entry' if development_prefix else 'assembly_game_entry',
        inputs=inputs, resource_targets=target_inputs, full_game_ready=ready))
    start = time.monotonic()
    timed_out = False
    with (run / 'stdout.log').open('xb') as stdout, (run / 'stderr.log').open('xb') as stderr:
        child = None
        try:
            child = subprocess.Popen(command, cwd=run, env=child_env, stdout=stdout, stderr=stderr,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            R.write_json(output / 'owned-process.json', dict(pid=child.pid, EXE=build['EXE'],
                CreateNoWindow=os.name == 'nt', resource_preparation=resource_ref))
            try:
                exit_code = child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                child.kill()
                exit_code = child.wait(timeout=10)
        except BaseException:
            if child is not None and child.poll() is None:
                child.kill()
                child.wait(timeout=10)
            raise
    after = R.snapshots(inputs + [resource_ref] + target_inputs)
    reports = [R.artifact(p) for p in sorted(run.glob('*.bin'))]
    progress = None
    progress_error = None
    if not timed_out:
        try:
            progress = entry_progress(pe, reports)
        except ValueError as error:
            # Preserve the exit record for diagnostics, even on inconsistent reports.
            progress_error = str(error)
    result = dict(verified=True, scope='development_assembly_entry' if development_prefix else 'assembly_game_entry',
        actual_build=build_ref, actual_PE=pe_ref, EXE=build['EXE'], owned_PID=child.pid,
        temporary_directory=temp,
        resource_preparation=resource_ref, preparation_completed_before_process_creation=True,
        process_exit=exit_code, natural_termination=not timed_out, timed_out=timed_out,
        elapsed_seconds=time.monotonic() - start, Native_executed=True,
        input_artifacts_verified_before_and_after=True, checked_after=after, reports=reports,
        stdout=R.artifact(run / 'stdout.log'), stderr=R.artifact(run / 'stderr.log'),
        entry_progress=progress, entry_progress_error=progress_error,
        native_report_semantics_validated=False, account_or_token_files_read=False,
        full_game_ready=ready)
    R.write_json(output / 'execution.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('build', 'pe-verification', 'main-owner-verification'):
        parser.add_argument('--' + name, type=Path, required=True)
        parser.add_argument('--' + name + '-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--timeout', type=int, default=65)
    parser.add_argument('--development-prefix', action='store_true')
    args = parser.parse_args()
    result = launch(R.accepted_cli_ref(args.build, args.build_sha256),
        R.accepted_cli_ref(args.pe_verification, args.pe_verification_sha256),
        R.accepted_cli_ref(args.main_owner_verification, args.main_owner_verification_sha256),
        args.output, development_prefix=args.development_prefix, timeout=args.timeout)
    print(json.dumps(R.artifact(args.output / 'execution.json')))
    if result['timed_out']:
        raise SystemExit(124)
    raise SystemExit(result['process_exit'])


if __name__ == '__main__':
    main()
