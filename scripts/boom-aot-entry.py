"""Run a verified BoomAOT server entry in a fresh private directory without a JVM."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil
import struct


spec = spec_from_file_location('boom_pe', Path(__file__).with_name('boom-aot-pe.py'))
PE = module_from_spec(spec)
spec.loader.exec_module(PE)
LAUNCH = PE.B._load('launch-assembly-entry')
R = LAUNCH.R
FEEDBACK = PE.B._load('boom-aot-feedback')


def next_batch(output, run, status, stop):
    """Preserve the process evidence before deriving a new compiler request."""
    if (not stop or stop['distinct'] or run['entry_progress_error'] or not run['entry_progress']
            or run['entry_progress']['Main_stages'] != [1, 1, 0]
            or run['entry_progress']['main_context'] != stop['context']):
        return None
    pe = R.load(run['actual_PE'])
    data = R.checked(status['vm-entry-status.bin']).read_bytes()
    R.require(LAUNCH.ROUTE.rows(data) == stop, 'Unexpected process diagnostic')
    rows = PE.CLASSES.decode(R.checked(status[PE.CLASSES.FILE]).read_bytes(), R.load(pe['classes']))
    observation = dict(verified=True, execution=R.artifact(output / 'entry/execution.json'),
                       actual_build=run['actual_build'], actual_PE=run['actual_PE'],
                       timed_out=run['timed_out'], natural_termination=run['natural_termination'],
                       process_exit=run['process_exit'], Main_stages=run['entry_progress']['Main_stages'],
                       original_Context=stop['context'], main_source_row=stop['main'],
                       first_diagnostic_row=stop['first_process'], context_row_drops=struct.unpack_from('<I', data, 316)[0],
                       class_failures=rows, full_game_ready=False)
    ref = PE.write(output / 'observation.json', observation)
    result = FEEDBACK.analyze(ref, output / 'next')
    print('original classes ready', rows['ready'], 'feedback', result['status'], flush=True)
    return PE.write(output / 'feedback.json', dict(result, observation=ref))


def follow_up(candidate, output, feedback):
    """Only a complete, independently verified runtime extension can trigger one relaunch."""
    if not feedback:
        return None
    result = R.load(feedback)
    if result['status'] == 'ordinary_methods_paired':
        replay = PE.B._load('boom-aot-ordinary-replay')
        parent = replay.confirm(candidate, result)
        return follow_up(parent, output, result['registered'])
    if result['status'] == 'record_objects_paired' and 'path' in (result.get('record') or {}):
        return PE.B._load('boom-aot-record-image').link(candidate, feedback, output / 'record-image')
    if (result['status'] in ('factory_symbols_paired', 'factory_dependencies_paired', 'method_dependencies_paired')
            and 'path' in (result.get('cumulative') or {})):
        case = R.load(result['cumulative'])
        history = case['cumulative']
        key = 'method_batch' if result['status'] == 'method_dependencies_paired' else 'factory_symbols'
        R.require(history['observation'] == result['observation'] and history[key] == result[key]
                  and not result.get('demand_constants') and not result.get('ordinary_directories')
                  and R.load(result['observation'])['actual_build'] == candidate,
                  'Cumulative request does not belong to this launch')
        if 'path' not in (case.get('demand_constants') or {}):
            return None
        origin = R.load(case['observation'])['actual_build']
        return PE.B._load('boom-aot-demand-image').link(origin, result['cumulative'], output / 'cumulative-image')
    if result['status'] == 'method_dependencies_paired' and 'path' in (result.get('ordinary_directories') or {}):
        R.require(not result.get('demand_constants'), 'Ambiguous launch metadata')
        return PE.B._load('boom-aot-ordinary-image').link(candidate, feedback, output / 'ordinary-image')
    if result['status'] == 'method_dependencies_paired' and 'path' in (result.get('demand_constants') or {}):
        return PE.B._load('boom-aot-demand-image').link(candidate, feedback, output / 'demand-image')
    if result['status'] != 'metadata_verified':
        return None
    audit = result['metadata_checks']
    proof = R.load(audit)
    build = R.load(candidate)
    R.require(proof['verified'] and proof['parent'] == candidate and not build.get('callback_audit')
              and all(result[k] == proof[k] for k in ('metadata', 'members', 'storage', 'extension')),
              'Unrelated or repeated callback relaunch')
    relink = PE.B._load('boom-aot-relink')
    needed = relink.required_space(build, R.load(proof['guards']))
    free = shutil.disk_usage(output).free
    if free < needed:
        return dict(deferred='disk_space', required_bytes=needed, free_bytes=free, audit=audit)
    current = relink.link(audit, output / 'callback-image')
    heap = PE.B._load('boom-aot-heap')
    return dict(candidate=heap.refresh(current, output), audit=audit)


def _execute(candidate, output, *, development_prefix, timeout):
    R.require(not output.exists(), 'Expected a fresh BoomAOT launch directory')
    build = R.load(candidate)
    owner = build['main_owner']
    R.inspect(candidate, owner, output / 'entry/resources')
    output.mkdir()
    pe = PE.verify(candidate, output)
    run = LAUNCH.launch(candidate, pe, owner, output / 'entry',
                        development_prefix=development_prefix, timeout=timeout)
    status = {Path(r['path']).name: r for r in run['reports']}
    stop = None
    if run['natural_termination'] and run['process_exit'] == 86 and 'vm-entry-status.bin' in status:
        raw = R.checked(status['vm-entry-status.bin']).read_bytes()
        try:
            stop = LAUNCH.ROUTE.rows(raw)
        except ValueError:
            # Keep the full raw process evidence even for a different exit-86 failure.
            pass
    receipt = dict(verified=run['verified'], candidate=candidate, pe=pe,
                   execution=R.artifact(output / 'entry/execution.json'), executed=run['Native_executed'],
                   process_exit=run['process_exit'], timed_out=run['timed_out'], entry_progress=run['entry_progress'],
                   entry_progress_error=run['entry_progress_error'], stop=stop, full_game_ready=False,
                   actual_graph_installed=False)
    print('native process', receipt['process_exit'], receipt['entry_progress'], stop, flush=True)
    R.write_json(output / 'process.json', receipt)
    return build, run, status, receipt


def start(candidate, output, *, development_prefix=False, timeout=120):
    R.require(development_prefix and type(timeout) is int and 1 <= timeout <= 3600,
              'Explicit development entry and bounded timeout required')
    root = R.destination(output)
    previous = owned = images = None
    iteration = 0
    while True:
        output = R.destination(output)
        build, run, status, receipt = _execute(candidate, output, development_prefix=development_prefix,
                                               timeout=timeout)
        current = (owned, receipt['execution']) if owned else None
        if previous and current:
            try:
                receipt['retired_intermediate'] = images.retire(previous, current)
            except (OSError, ValueError, KeyError, TypeError, IndexError) as error:
                print('intermediate cleanup skipped:', error, flush=True)

        receipt['feedback'] = next_batch(output, run, status, receipt['stop'])
        follow = follow_up(candidate, output, receipt['feedback'])
        if not follow and run['process_exit'] == 74 and 'demand_audit' in build and build['heap_budget'] == 1 << 30:
            retry = PE.B._load('boom-aot-heap-retry')
            follow = retry.retry(candidate, receipt['execution'], output / 'heap-retry')
        if follow:
            receipt['follow_up'] = follow
        if not follow or 'candidate' not in follow:
            R.write_json(output / 'verification.json', receipt)
            return receipt

        # Only LINK outputs created by this invocation may become disposable.
        # Keep the original input and the last working executable intact.
        candidate = follow['candidate']
        previous, owned = current, None
        if isinstance(candidate, dict) and Path(candidate['path']) == output / 'ordinary-image/verification.json':
            if images is None:
                images = PE.B._load('boom-aot-intermediate')
            try:
                owned = images.capture(output, candidate)
            except (OSError, ValueError) as error:
                print('retaining intermediate:', error, flush=True)
        iteration += 1
        directory = 'relaunch' if iteration == 1 else f'relaunch-{iteration:04d}'
        receipt['next_output'] = str(root / directory)
        R.write_json(output / 'verification.json', receipt)
        output = root / directory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--candidate-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--development-prefix', action='store_true')
    parser.add_argument('--timeout', type=int, default=120)
    args = parser.parse_args()
    run = start(R.accepted_cli_ref(args.candidate.absolute(), args.candidate_sha256), args.output.absolute(),
                development_prefix=args.development_prefix, timeout=args.timeout)
    raise SystemExit(124 if run['timed_out'] else run['process_exit'])


if __name__ == '__main__':
    main()
