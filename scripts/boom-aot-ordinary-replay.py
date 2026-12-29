"""Carry ordinary methods across consecutive, independently observed native stops.

The compiler cache for a new stop belongs to the actual PE. The linker regenerates
one cumulative method pack, diagnostic bank and set of directories from their last
common owner. No intermediate image is substituted for the observed process.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('ordinary_predecessor', Path(__file__).with_name('boom-aot-ordinary-image.py'))
O = module_from_spec(spec)
spec.loader.exec_module(O)
B, I, P = O.B, O.I, O.P
C, F = I.C, P.F
D = B._load('boom-aot-method-demand')
read, require, write = B.read, B.require, B.write


def isolated_stop(receipt, build, fields, words):
    observed = read(receipt)
    require(isinstance(words, list) and len(words) == 6 and all(type(n) is int and n >= 0 for n in words)
            and observed['verified'] and observed['natural_termination'] and not observed['timed_out']
            and observed['process_exit'] == 86 and observed['Main_stages'] == [1, 1, 0]
            and not fields['distinct'] and fields['context'] == observed['original_Context']
            and fields['first_process'] == fields['main'] == observed['first_diagnostic_row']
            == observed['main_source_row'] == words[0]
            and words[1] == 1 and words[4:] == [0, 0]
            and read(observed['actual_build']) == build, 'Different ordinary method observation')


def checkpoint(build, bank, words, case, ref):
    state = read(ref)
    key = C.identity(build, words, bank, case['inputs'], case['inventory'])
    require(state['key'] == key and not any(state[k] for k in B.FLAGS), 'Unrelated method checkpoint')
    records = [read(group) for group in state['groups']]
    require(records and C.inventory_of(records) == state['methods'], 'Incomplete method checkpoint')
    ids = {u['UID'] for group in records for u in group['units']}
    require(words[3] in {u['UID'] for u in records[0]['units']}, 'Missing observed method in first group')
    return state, ids


def source(build, receipt, fields, words):
    """Verify both bank generations and the common parent before reusing any method."""
    isolated_stop(receipt, build, fields, words)
    audit = read(build['ordinary_audit'])
    case = read(audit['feedback'])
    parent, proposal, _, directories = O.records(build['previous_build'], case)
    require(build['verified'] and build['linked'] and build['development_only'] and not build['full_game_ready']
            and build['inputs_before_after_equal'] and audit['verified'] and not any(audit[k] for k in B.FLAGS)
            and audit['parent'] == build['previous_build'] and audit['guards'] == build['guard_plan']
            and audit['ordinary_directories'] == case['ordinary_directories']
            and directories['guards'] == audit['guards'] and build['objects'].count(proposal['pack']['object']) == 1
            and all(build[k] == parent[k] for k in ('translation', 'runtime', 'main_owner', 'server_argument')),
            'Detached ordinary method pack')
    root, inventory, owners, text, ml = B._load('boom-aot-record-image').installed(parent)
    bank = owners[P.ORDINARY]
    current, remaining = I.surviving(build, bank, text, proposal['retirements'])
    installed = I.current_banks(build, owners, proposal['retirements'])
    require(current == installed[P.ORDINARY] and bank['object'] == case['bank'] and inventory == case['inventory']
            and F.ordinary_stop(fields, remaining) == F.ordinary_stop(fields, text) == words
            and F.ordinary_stop(case['diagnostic'], text) == case['words']
            and case['method'] == case['words'][3] and proposal['assembler'] == ml,
            'Unrelated surviving ordinary diagnostic')
    state, methods = checkpoint(parent, bank, case['words'], case, case['checkpoint'])
    require(sorted(methods) == proposal['original_methods'] and words[3] not in methods,
            'Wrong retained method inventory')
    retained = dict(build=build, bank=current, methods=methods, groups=state['groups'])
    return case, state, retained, parent, root, owners, text


def merge(prior, delta, methods, added, expansion, uid):
    require(methods and added and methods.isdisjoint(added) and uid in added
            and prior['methods'] == len(methods) and delta['methods'] == len(added)
            and expansion['methods'] == len(methods) + len(added),
            'Overlapping or incomplete ordinary continuation')
    dispatch = read(expansion['adapters'])
    retired = dispatch['closure'].get('retire')
    require(isinstance(retired, list) and retired == sorted(set(retired))
            and dispatch['closure'] == expansion['closure'] and not dispatch.get('receiver_pruning')
            and f'boom_m{uid}' in retired and set(retired) <= {f'boom_m{n}' for n in methods | added},
            'Different ordinary retirement set')
    return dict(key=prior['key'], methods=expansion['methods'], groups=[*prior['groups'], *delta['groups']], **B.FLAGS)


def compile_continuation(folder, parent, words, owners, runtime, text, retained, receipt):
    """Speculative receiver coverage cannot hold an otherwise linkable method batch open."""
    def compile_batch(path, receivers):
        return D.compile_methods(path, parent, words, F.Sources, owners, runtime, ordinary=text,
                                 retained=retained, receipt=receipt, receivers=receivers)

    result = compile_batch(folder, True)
    prefetch = result.get('dispatch_prefetch') or {}
    expansion = result.get('expansion') or {}
    if not prefetch.get('receivers') or 'path' in (expansion.get('ordinary_symbols') or {}):
        return result
    if expansion.get('reason') == 'disk_space':
        return result
    trial = write(folder / 'receiver-attempt.json', result)
    observed = compile_batch(folder / 'observed', False)
    return dict(observed, deferred_receivers=trial)


def prepare(folder, build, receipt, fields, words):
    case, prior, retained, parent, root, owners, text = source(build, receipt, fields, words)
    _, _, _, base = I.installed_inputs(root)
    earlier, _, _, _ = F.ordinary_source(base)
    _, runtime = F.callback_owners(base, earlier)
    result = compile_continuation(folder, parent, words, owners, runtime, text, retained, receipt)
    current = dict(result, diagnostic=fields, words=words, bank=retained['bank']['object'],
                   previous_feedback=read(build['ordinary_audit'])['feedback'])
    expansion = result.get('expansion')
    if not expansion or result['status'] != 'method_dependencies_paired':
        return current
    require(result['inputs'] == case['inputs'] and result['inventory'] == case['inventory'],
            'Changed ordinary compiler or inputs')
    delta, added = checkpoint(build, retained['bank'], words, case, result['checkpoint'])
    combined = merge(prior, delta, retained['methods'], added, expansion, words[3])
    history = dict(observation=receipt, previous=current['previous_feedback'], delta=result['checkpoint'],
                   prior=case['checkpoint'], words=words)
    # The earlier observation and cache identity are needed by the common-parent
    # directory builder. Keep the actual observation separately and check both at link time.
    batch = dict(continuation=history, checkpoint=write(folder / 'combined.json', combined), expansion=expansion,
                 **{k: case[k] for k in ('status', 'observation', 'diagnostic', 'words', 'method', 'bank',
                                         'inputs', 'inventory', 'previous_feedback')}, **B.FLAGS)
    return dict(current, status='ordinary_methods_paired', combined=write(folder / 'batch.json', batch))


def confirm(candidate, current):
    """Bind the combined directory proposal to the latest process before allowing a relaunch."""
    build = read(candidate)
    receipt, fields, words = current['observation'], current['diagnostic'], current['words']
    case, prior, retained, _, _, _, _ = source(build, receipt, fields, words)
    batch = read(current['combined'])
    stage = read(current['registered'])
    history = batch['continuation']
    require(read(receipt)['actual_build'] == candidate and current['status'] == 'ordinary_methods_paired'
            and current['bank'] == retained['bank']['object'] and current['method'] == words[3]
            and current['previous_feedback'] == read(build['ordinary_audit'])['feedback']
            and history == dict(observation=receipt, previous=current['previous_feedback'], prior=case['checkpoint'],
                                delta=current['checkpoint'], words=words)
            and current['inputs'] == case['inputs'] and current['inventory'] == case['inventory']
            and all(batch[k] == case[k] for k in ('observation', 'diagnostic', 'words', 'method', 'bank',
                                                  'inputs', 'inventory', 'status', 'previous_feedback'))
            and all(stage[k] == v for k, v in batch.items()) and current['expansion'] == batch['expansion']
            and not any(r[k] for r in (current, batch, stage) for k in B.FLAGS),
            'Unrelated ordinary continuation')
    delta, added = checkpoint(build, retained['bank'], words, case, current['checkpoint'])
    require(read(batch['checkpoint']) == merge(prior, delta, retained['methods'], added, batch['expansion'], words[3]),
            'Different combined method checkpoint')
    return build['previous_build']
