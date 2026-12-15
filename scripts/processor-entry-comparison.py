"""Compare a processor-startup observation with an ordinary assembly launch.

Identical exit codes do not establish that two processes reached the same
provider. Read each run's own reports and keep divergent runs as evidence.
The comparison cannot establish which operation caused a failure.
"""
import importlib.util
from pathlib import Path
import struct


def load(name):
    spec = importlib.util.spec_from_file_location(
        'processor_observation_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = load('launch-assembly-entry')
QUERY = load('jna-last-error-source')
SYMBOL = load('jna-symbol-source')
R = ENTRY.R
require = R.require
REPORTS = {
    QUERY.REPORT_FILE: QUERY.decode,
    SYMBOL.L.REPORT_FILE: SYMBOL.L.decode,
    SYMBOL.REPORT_FILE: SYMBOL.decode,
}
NAMES = {'vm-entry-status.bin', 'entry-heap.bin', *REPORTS}


def profile(pe, directory, reports, exit_code):
    directory = R.destination(directory)
    files = {}
    for ref in reports:
        path = Path(ref['path'])
        if path.name not in NAMES:
            continue
        require(path.name not in files and path.parent == directory,
                'Ambiguous or foreign startup report')
        files[path.name] = ref
    require(files.keys() == NAMES, 'Missing processor startup report')
    progress = ENTRY.entry_progress(pe, list(files.values()))
    require(progress is not None, 'Missing VM entry progress')
    # ABI 14 records the intended process exit before writing the reports.
    # A later failure writing them must not look like the same startup stop.
    vm = R.checked(files['vm-entry-status.bin']).read_bytes()
    require(struct.unpack_from('<I', vm, 80)[0] == exit_code,
            'Process exit differs from VM entry report')
    return dict(progress=progress, **{
        name: decode(R.checked(files[name]).read_bytes()) for name, decode in REPORTS.items()
    })


def differences(ordinary, observed):
    require(ordinary.keys() == observed.keys() == {'progress', *REPORTS},
            'Incomplete startup comparison')
    return sorted(name for name in ordinary if ordinary[name] != observed[name])


def compare(launch_ref, plan_ref, observation_ref):
    """Require a separate, privately staged observation of the exact same image."""
    launch, plan, observation = map(R.load, (launch_ref, plan_ref, observation_ref))
    require(launch['verified'] and launch['natural_termination'] and not launch['timed_out']
            and launch['input_artifacts_verified_before_and_after']
            and launch['entry_progress_error'] is None and not launch['account_or_token_files_read'],
            'Ordinary account-free launch required')
    require(observation['verified'] and R.same(launch['actual_build'], observation['actual_build'])
            and R.same(launch['actual_PE'], observation['actual_PE']),
            'Different assembly build or PE')
    pe, build = map(R.load, (launch['actual_PE'], launch['actual_build']))
    require(pe['verified'] and build['verified'] and pe['complete_named_relocation_closure']
            and R.same(pe['actual_build'], launch['actual_build'])
            and R.same(pe['EXE'], build['EXE']) and R.same(launch['EXE'], build['EXE']),
            'Different verified entry')
    normal = R.destination(launch['temporary_directory'])
    project = R.destination(plan['project'])
    require(normal == Path(launch_ref['path']).parent / 'run' and normal != project
            and project == Path(plan_ref['path']).parent / 'project'
            and Path(observation_ref['path']).parent == project.parent
            and plan.get('temporary_directory') == str(project),
            'Independent private temporary directories required')
    for key, actual, name in [('executable', 'EXE', 'boom-vm-entry.exe'),
                              ('runtime', 'runtime_copy', 'boom-runtime.dll')]:
        require(R.reference(plan[key])['digest'] == R.reference(build[actual])['digest']
                and R.checked(plan[key]) == project / name, 'Different observed ' + key)
    execution = R.load(observation['execution'])
    # Class definition observations store the owner next to the exit receipt.
    owner_ref = observation.get('owned_process')
    if owner_ref is None:
        owner_ref = R.artifact(project.parent / 'observation' / 'owned-process.json')
    owner = R.load(owner_ref)
    require(Path(observation['execution']['path']).parent == project.parent / 'observation'
            and Path(owner_ref['path']).parent == project.parent / 'observation',
            'Observation receipts belong to a different run')
    require(owner['created_by_this_tool'] and owner['debug_only_this_process']
            and R.same(owner['executable'], plan['executable'])
            and owner['pid'] == execution['owned_pid'] != launch['owned_PID']
            and execution['exit_event_seen'] and not execution['timed_out'] and not execution['error']
            and not execution['code_or_data_written'] and not execution['Context_kind_or_Java_fields_written'],
            'Distinct, unmodified observation required')
    ordinary = profile(pe, normal, launch['reports'], launch['process_exit'])
    require(ordinary['progress'] == launch['entry_progress'], 'Recorded launch progress differs')
    reports = [R.artifact(project / name) for name in sorted(NAMES)]
    if 'exit_code' in observation:
        require(execution['exit_code'] == observation['exit_code'], 'Different observation exit')
    else:
        vm, = (ref for ref in reports if Path(ref['path']).name == 'vm-entry-status.bin')
        require(R.same(vm, observation['final_VM_report']), 'Different final VM report')
    observed = profile(pe, project, reports, execution['exit_code'])
    changed = differences(ordinary, observed)
    if execution['exit_code'] != launch['process_exit']:
        changed.append('exit_code')
    return dict(verified=True, same_startup_reports=not changed, differences=changed,
                launch=launch_ref, observation=observation_ref, plan=plan_ref,
                owner=owner_ref, observed_reports=reports, ordinary=ordinary, observed=observed,
                full_game_ready=False)
