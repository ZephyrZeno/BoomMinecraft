"""Link a fully registered ordinary batch against its verified native predecessor."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('ordinary_directories', Path(__file__).with_name('boom-aot-ordinary-directories.py'))
N = module_from_spec(spec)
spec.loader.exec_module(N)
I, E, B, A = N.I, N.E, N.B, N.A
P, RL = I.P, I.RL
read, write, checked, require = I.read, I.write, I.checked, I.require
LABELS = {**N.SYMBOLS, N.P.DIRECTORY: A.SYMBOLS[N.P.DIRECTORY]}


def records(candidate, case):
    observation = read(case['observation'])
    build = read(candidate)
    prior = read(build['record_audit'] if 'record_audit' in build else build['demand_audit'])
    proposal = read(case['expansion']['ordinary_symbols'])
    targets, directories = read(case['ordinary_targets']), read(case['ordinary_directories'])
    require(observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and observation['actual_build'] == candidate and observation['process_exit'] == 86
            and observation['main_source_row'] == observation['first_diagnostic_row'] == case['words'][0]
            and case['status'] == 'method_dependencies_paired' and not any(case[k] for k in B.FLAGS)
            and case['previous_feedback'] == prior['feedback'] and prior['verified']
            and build['verified'] and build['linked'] and build['development_only'] and not build['full_game_ready']
            and build['inputs_before_after_equal'] and build['tool'] == 'BoomAOT' and build['server_argument'] == 'nogui'
            and all(r['verified'] and not r['runtime_metadata_installed'] and not any(r[k] for k in B.FLAGS)
                    for r in (proposal, targets, directories)), 'Expected a verified ordinary launch batch')
    require(targets['observation'] == case['observation'] and targets['checkpoint'] == case['checkpoint']
            and targets['batch'] == case['expansion']['ordinary_symbols']
            and directories['targets'] == case['ordinary_targets']
            and proposal['previous_guards'] == build['guard_plan'] and proposal['previous_image'] == build['EXE']
            and proposal['dispatch'] == case['expansion']['adapters'] and proposal['assembler'] == case['inputs'][1]
            and proposal['original_methods'] == [r['uid'] for r in directories['frames']['records']]
            and len(proposal['original_methods']) == case['expansion']['methods']
            and case['method'] in proposal['original_methods'], 'Unrelated ordinary directory generation')
    N.O.imports(targets['promotion'], proposal)
    return build, proposal, targets, directories


def roles(directories):
    expected = {N.P.ROM}
    if 'caller_frames' in directories:
        expected.update(N.CALLERS.SYMBOLS)
    for kind, role in N.D.ROLES.items():
        if directories['dispatch'][kind]['added']:
            expected.add(role)
    actual = [unit['role'] for unit in directories['units']]
    require(set(actual) == expected and len(actual) == len(expected), 'Incomplete ordinary directory replacements')
    return actual


def compose(build, proposal, targets, directories):
    dispatch = read(proposal['dispatch'])
    labels = dispatch['closure']['retire']
    additions = [proposal['pack'], *dispatch.get('units', [])]
    ml = proposal['assembler']
    for unit in proposal['retirements'] + additions:
        I.verify_pair(unit, ml)
    changes, owners = P.symbol_projection(proposal['retirements'], additions, labels)
    basic = P.INC.guard_plan(build, changes, len(proposal['original_methods']))
    plan = dict(basic, verified=True)
    require(plan == read(proposal['guards']) and owners == proposal['symbol_owners']
            and dispatch['closure']['all_imports_resolved'] and not dispatch['deferred_calls']
            and not dispatch.get('receiver_pruning'), 'Different ordinary symbol or guard plan')
    current = {unit['role']: unit for unit in changes}
    require(len(current) == len(changes) and current.keys().isdisjoint(LABELS), 'Repeated ordinary role')
    stages = [([targets['unit']], [N.P.DIRECTORY], targets['guards']),
              (directories['units'], roles(directories), directories['guards'])]
    for units, names, guard_ref in stages:
        plan = E.guard_plan(plan, units, names)
        require(plan == read(guard_ref), 'Different ordinary directory guard plan')
        for unit in units:
            I.verify_pair(unit, ml)
            I.combine(current, unit, LABELS[unit['role']], owners)
    trace = directories['frames']['trace']
    imports = directories['frames']['imports']
    require(build['objects'].count(trace) == 1 and plan['objects'].count(trace) == 1
            and imports == sorted('boom_trace_method' + str(uid) for uid in proposal['original_methods'])
            and set(imports) <= B.COFF.link_symbols(checked(trace))[0]
            and owners.keys().isdisjoint(imports), 'Different original stack trace provider')
    owners.update(dict.fromkeys(imports, trace))
    physical = RL.physical_plan(build, plan, list(current.values()))
    return plan, physical, owners


def prepare(candidate, feedback, folder, reserve_bytes):
    case = read(feedback)
    build, proposal, targets, directories = records(candidate, case)
    needed = RL.required_space(build, read(directories['guards']), reserve_bytes)
    free = shutil.disk_usage(folder.parent).free
    if free < needed:
        return dict(deferred='disk_space', required_bytes=needed, free_bytes=free)
    plan, physical, owners = compose(build, proposal, targets, directories)
    closure = read(build['closure'])
    folder.mkdir()
    response, report = RL.L.LINK.prepare(dict(build, export_count=closure['export_count']), physical,
                                        build['libraries'], folder / 'boom-vm-entry.exe', checked=checked,
                                        required_owners=owners)
    first = proposal['coff']
    expected = sum(len(u['add_exports']) for u in directories['units'])
    require(report['verified'] and report['definitions'] == first['definitions'] + expected
            and all(report[k] == first[k] for k in ('objects', 'libraries', 'entry_object', 'export_count', 'imports'))
            and all(report['required_owners'][k] == i for k, i in first['required_owners'].items()),
            'Unexpected whole-image ordinary symbol change')
    audit = write(folder / 'admission.json', dict(verified=True, parent=candidate, feedback=feedback,
                  ordinary_directories=case['ordinary_directories'], guards=directories['guards'],
                  guard_sites=plan['sites'], coff=report, symbol_owners=owners,
                  runtime_metadata_installed=False, **B.FLAGS))
    print('verified ordinary image', report['objects'], 'objects', report['changed_units'], 'changed',
          len(owners), 'owners', plan['sites'], 'guard sites', flush=True)
    return dict(audit=audit, response=response, build=build, assembler=proposal['assembler'], guards=plan)


def link(candidate, feedback, folder, *, reserve_bytes=1 << 30):
    selected = prepare(candidate, feedback, folder, reserve_bytes)
    return I.emit(candidate, feedback, folder, selected, reserve_bytes, 'ordinary_audit')


def guard_inputs(result, parent, guards, closure, previous_inputs):
    audit = read(result['ordinary_audit'])
    case = read(audit['feedback'])
    previous, _, _, directories = records(result['previous_build'], case)
    require(audit['verified'] and not audit['runtime_metadata_installed'] and not any(audit[k] for k in B.FLAGS)
            and audit['parent'] == result['previous_build'] and audit['guards'] == result['guard_plan']
            and audit['coff'] == closure and audit['guard_sites'] == guards['sites']
            and audit['ordinary_directories'] == case['ordinary_directories']
            and directories['guards'] == result['guard_plan'] and not previous.get('ordinary_audit')
            and not previous.get('callback_audit') and not previous.get('heap_transition')
            and all(previous[k] == result[k] for k in ('parent', 'parent_PE', 'runtime', 'main_owner', 'libraries',
                                                        'server_argument', 'heap_budget', 'translation', 'linker'))
            and result['objects'][-1] == previous['objects'][-1], 'Wrong ordinary predecessor')
    base = previous_inputs(previous, parent, read(previous['guard_plan']), read(previous['closure']))
    return [result['ordinary_audit'], result['previous_build'], audit['feedback'], case['ordinary_targets'],
            case['ordinary_directories'], case['expansion']['ordinary_symbols'], previous['guard_plan'],
            previous['closure'], *base]


def observation(build, fields, output, receipt):
    """Reconstruct both installed generations before proposing a surviving factory."""
    audit = read(build['ordinary_audit'])
    case = read(audit['feedback'])
    previous, added, _, directories = records(build['previous_build'], case)
    if 'record_audit' in previous:
        records_module = B._load('boom-aot-record-image')
        _, _, installed, text, assembler = records_module.installed(previous)
        active = installed[P.ORDINARY]
    else:
        _, _, prior, base = I.installed_inputs(previous)
        earlier, text, _, _ = P.F.ordinary_source(base)
        active, text = I.surviving(previous, earlier, text, prior['retirements'])
    change, text = I.surviving(build, active, text, added['retirements'])
    words = P.F.ordinary_stop(fields, text)
    if words and words[1] == 1 and words[4:] == [0, 0] and not fields['distinct']:
        replay = B._load('boom-aot-ordinary-replay')
        return replay.prepare(output, build, receipt, fields, words)
    result = dict(status='ordinary_observed')
    if words and words[1] == 3 and words[-1] == 186 and not fields['distinct']:
        if 'record_audit' not in previous:
            original, runtime = P.F.callback_owners(base, earlier)
            installed = I.current_banks(previous, original, prior['retirements'])
            assembler = runtime['assembler']
            require(prior['assembler'] == assembler, 'Different demand assembler')
        owners = I.current_banks(build, installed, added['retirements'])
        require(owners[P.ORDINARY] == change and added['assembler'] == assembler,
                'Wrong ordinary diagnostic or assembler')
        factory = B._load('boom-aot-installed-factory')
        stage = factory.prepare(output, receipt, build, case, previous, added, directories, owners, words, text)
        result['factory_symbols'] = stage
        if 'path' in stage:
            result['status'] = 'factory_symbols_paired'
    return dict(result, diagnostic=fields, words=words, bank=change['object'],
                previous_feedback=audit['feedback'], **B.FLAGS)
