"""Keep only the latest private executable in an ordinary-method replay chain.

The caller only hands out ownership for outputs created during this invocation.
Neither a CLI candidate nor an image discovered by reading a receipt is owned.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import stat


spec = spec_from_file_location('image_paths', Path(__file__).with_name('stage-jdk-runtime-resources.py'))
R = module_from_spec(spec)
spec.loader.exec_module(R)
FILES = ('EXE', 'current_link_map')


def identity(path):
    info = R.destination(path).lstat()
    R.require(stat.S_ISREG(info.st_mode) and info.st_ino and info.st_nlink == 1,
              'Expected a private regular intermediate file')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def capture(output, candidate):
    """Capture identities directly after LINK. Never derive deletion paths from a receipt."""
    folder = R.destination(output / 'ordinary-image')
    if Path(candidate['path']) != folder / 'verification.json':
        return None
    build = R.load(candidate)
    if 'ordinary_audit' not in build:
        return None
    exe = folder / 'boom-vm-entry.exe'
    files = (exe, exe.with_suffix('.map'))
    R.require(all(Path(build[k]['path']) == path for k, path in zip(FILES, files)), 'Different private output')
    return dict(candidate=candidate, folder=folder, files=files, identities=tuple(map(identity, files)))


def evidence(owned, execution):
    candidate = owned['candidate']
    build, run = R.load(candidate), R.load(execution)
    pe, audit = R.load(run['actual_PE']), R.load(build['ordinary_audit'])
    R.require(build['verified'] and build['linked'] and build['inputs_before_after_equal']
              and build['development_only'] and build['tool'] == 'BoomAOT' and build['server_argument'] == 'nogui'
              and not build['full_game_ready'] and audit['verified'] and audit['parent'] == build['previous_build']
              and audit['guards'] == build['guard_plan'] and pe['verified'] and pe['complete_named_relocation_closure']
              and run['actual_build'] == pe['actual_build'] == candidate and run['EXE'] == pe['EXE'] == build['EXE']
              and run['verified'] and run['Native_executed'] and run['input_artifacts_verified_before_and_after']
              and not run['account_or_token_files_read'] and not run['full_game_ready']
              and run['natural_termination'] and not run['timed_out'] and run['process_exit'] == 86
              and not run['entry_progress_error'] and (run['entry_progress'] or {}).get('Main_stages') == [1, 1, 0],
              'Unconfirmed ordinary execution')
    R.require(owned == capture(owned['folder'].parent, candidate), 'Private files changed since link')
    for k in FILES:
        R.checked(build[k])
    return build, audit, run, pe


def plan(previous, current):
    """Accept only two fully executed packs derived from the same, retained base."""
    old, prior_run = previous
    new, next_run = current
    first, prior, run, _ = evidence(old, prior_run)
    last, audit, successor, pe = evidence(new, next_run)
    source = R.load(prior['feedback'])
    case = R.load(audit['feedback'])
    history = case['continuation']
    observation = R.load(history['observation'])
    R.require(first['previous_build'] == last['previous_build']
              and first['guard_sites'] < last['guard_sites']
              and prior['feedback'] == history['previous'] and source['checkpoint'] == history['prior']
              and observation['verified'] and observation['execution'] == prior_run
              and observation['actual_build'] == old['candidate'] and observation['actual_PE'] == run['actual_PE']
              and history['words'][0] == observation['main_source_row'] == observation['first_diagnostic_row']
              and all(first[k] == last[k] for k in ('runtime', 'linker', 'libraries', 'translation', 'main_owner')),
              'Unrelated ordinary replacement')
    earlier, added, combined = map(R.load, (history['prior'], history['delta'], case['checkpoint']))
    R.require(added['methods'] > 0 and earlier['methods'] + added['methods'] == combined['methods']
              and earlier['groups'] + added['groups'] == combined['groups']
              and last['guard_sites'] - first['guard_sites'] == added['methods'], 'Missing retained methods')
    parent = R.load(first['previous_build'])
    inputs = [*pe['inputs'], *successor['checked_after'], *last['objects'], *first['objects'], *first['libraries'],
              first['linker'], first['link_response'], last['link_response'], first['runtime'], last['runtime'],
              *(build[k] for build in (parent, last) for k in FILES)]
    R.require(not set(old['files']).intersection(Path(r['path']) for r in inputs), 'Intermediate still in use')
    R.require('/BREPRO' in R.checked(first['link_response']).read_text('utf8').splitlines(),
              'Expected a deterministic link')
    for ref in (parent['EXE'], parent['current_link_map'], first['linker'], *first['libraries'], *first['objects']):
        R.checked(ref)
    return dict(previous=old['candidate'], successor=new['candidate'], previous_execution=prior_run,
                successor_execution=next_run, base=first['previous_build'], replay=first['link_response'],
                retained_methods=earlier['methods'], added_methods=added['methods'],
                files=[first[k] for k in FILES])


def retire(previous, current):
    old = previous[0]
    record = plan(previous, current)
    files, stamps = old['files'], old['identities']
    R.require(tuple(map(identity, files)) == stamps, 'Intermediate changed during verification')
    R.write_json(old['folder'] / 'retirement-plan.json', record)
    for path, stamp in zip(files, stamps):
        R.require(identity(path) == stamp, 'Intermediate was replaced')
        R.cleanup_temp((path, stamp[:2]))
    receipt = old['folder'] / 'retired.json'
    R.write_json(receipt, dict(record, released_bytes=sum(s[2] for s in stamps)))
    return R.artifact(receipt)
