"""Recover original compiler input from a linked server's source diagnostic rows."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location('entry_diagnostic_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUTE = _load('original-entry-stop-routing')
STUBS = _load('original-diagnostic-retirement-source')
BATCH = _load('original-retained-interface-batch')
REPLAY = _load('original-entry-replay')
CODE = BATCH.Q.B
require = ROUTE.require
ROW = re.compile(r'^boom_diagnostic_row(\d+) DWORD ([0-9,]+)\n QWORD ([^\n]+)\n', re.M)


def _diagnostics(text, owner, wanted):
    rows, stubs = {}, {}
    for match in ROW.finditer(text):
        row = int(match[1])
        if row in wanted:
            words = [int(w) for w in match[2].split(',')]
            require(row not in rows and len(words) == 6 and words[0] == row, 'Invalid original diagnostic row')
            rows[row] = dict(row=row, DWORDs=words, pointers=match[3], actual_owner=owner)
    for match in STUBS.STUB.finditer(text):
        row = int(match[2])
        if row in wanted:
            require(row not in stubs and row in rows and match[1] == 'boom_m' + str(rows[row]['DWORDs'][3]),
                    'Expected one method stop per source row')
            rows[row].update(canonical_symbol=match[1], canonical_stop=match[0])
            stubs[row] = match[1]
    require(rows.keys() == stubs.keys() == wanted and len(set(stubs.values())) == len(stubs),
            'Incomplete or aliased method diagnostics')
    return rows


def resolve(report, observation, receipt, owner, assembly, classes, selection, read_class):
    """Read original declarations for both scopes. The context location need not be the missing method."""
    fields = ROUTE.rows(report)
    require(observation['main_source_row'] == fields['main'] and not observation['context_row_drops'],
            'Main report disagrees with the recorded diagnostic')
    rows = _diagnostics(assembly, owner, {fields['main'], fields['first_process']})
    context = observation['original_Context']
    wanted = {context['UID']} | {row['DWORDs'][3] for row in rows.values()}
    owners, raw = {}, {}
    for cls in classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid in wanted:
                require(uid not in owners, 'Ambiguous original method ID')
                owners[uid] = cls, slot

    def original(uid):
        require(uid in owners, 'Missing original method ID')
        cls, slot = owners[uid]
        cid = cls['id']
        if cid not in raw:
            blob = read_class(cls)
            require(sha256(blob).hexdigest() == cls['origin']['sha256'], 'Original class bytes differ')
            raw[cid] = CODE.IR.Source(blob)
        return CODE._method(SimpleNamespace(raw=lambda row: raw[row['id']]), cls, slot,
                            selection['selected_methods'])

    location = None
    if context['UID'] in owners:
        info, source, body = original(context['UID'])
        op = next((op for op in CODE.IR.stream(body['bytes']) if op['pc'] == context['PC']), None) if body else None
        member = None
        if op and 178 <= op['opcode'] <= 185:
            cp = REPLAY.SOURCE.constant_index(op)
            require(cp is not None, 'Missing original member operand')
            member = source.member(cp)
        location = dict(original=info, operation=op, member=member)

    sources = {}
    for key, row in rows.items():
        target, _, code = original(row['DWORDs'][3])
        require(not target['access'] & 0x400, 'Abstract declaration is not a replay target')
        sources[key] = dict(verified=True, actual_build=observation['actual_build'], actual_PE=observation['actual_PE'],
                            actual_observation=receipt, actual_execution=observation['execution'],
                            original_Context=context, diagnostic=row, target=target,
                            caller=None if fields['distinct'] else location,
                            next_is_original_Java_Code_gap=code is not None,
                            next_source_kind='original-Java-Code' if code is not None else 'original-native-declaration',
                            selected_caller_not_misclassified_as_missing_Code=True, full_game_ready=False)
    routing = ROUTE.plan(report, observation, sources)
    return dict(routing=routing, sources=sources, context_location=location)


def prepare(sources, selection, stop, *, max_methods=512):
    """Walk original dependencies once and prepare the exact compiler requests."""
    batch = BATCH.partition(sources, selection, stop, max_methods=max_methods, reuse_virtual_tables=True,
                            follow_final_calls=True)
    batch.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'])
    batch['compiler_requests'] = REPLAY.requests(stop, batch)
    return batch


def complete_selection(sources, selection, stop, initial, delta, lazy, *, max_methods=512):
    """Reconcile class initialization with the original entry and all new virtual sites."""
    require(initial['compiler_requests'] == REPLAY.requests(stop, initial),
            'Initial request differs from the observed stop')
    initializers = _load('original-initializer-dispatch-batch')
    complete = initializers.complete_initializers(sources, selection, initial, delta,
                                                  max_methods=max_methods)
    methods = complete['original_method_roots']
    # A new initializer can call a previously unseen virtual site. Run the
    # same resolver again with the entire original prefix in its original order.
    extra = [{k: v for k, v in row.items() if k not in ('loader', 'owner')} for row in methods[1:]]
    batch = BATCH.partition(sources, selection, stop, max_methods=max_methods,
                            reuse_virtual_tables=True, extra_roots=extra, follow_final_calls=True)
    require(batch['original_method_roots'] == methods and not batch['deferred_UIDs'],
            'Initializer dispatch requires more original methods')
    batch.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                 entry=stop['actual_observation'], implicit_initializer_ids=complete['implicit_initializer_ids'],
                 initializer_method_ids=complete['initializer_method_ids'])
    requests = REPLAY.requests(stop, batch)
    changes = delta['source_map_additions']
    expected = {str(r['method_id']): dict(class_id=r['class_id'], name=r['name'],
                descriptor=r['descriptor'], source_sha256=r['class_sha256'], code_sha256=r['code_sha256'])
                for r in requests}
    require(requests[:len(initial['compiler_requests'])] == initial['compiler_requests']
            and expected == changes['selected_methods'], 'Selector changed original Class or Code')

    cache = BATCH.Q.V.I._cache(sources)
    pending = initializers.R.targets(changes, selection, methods, cache)
    require(sorted(lazy) == sorted(f'boom_m{uid}' for uid in pending),
            'Pending receiver inventory differs from the selection')
    sites = changes['selected_dispatch_sites']
    new_labels = {v['site'] for v in batch['virtual_sites'] if not v['site_selected']}
    new_labels.update(batch['required_interface_sites'])
    require(new_labels == sites.keys() and all(cache.site(k) == v for k, v in sites.items()),
            'New virtual sites differ from the complete batch')
    # A method outside the class constraint at one site may be callable at
    # another. Every site using the new table must independently exclude it.
    for site in batch['virtual_sites'] + batch['verified_interface_calls']:
        retained = set(site.get('shared_interface', {}).get('retained_targets', ()))
        require(all(uid in retained for uid, rows in pending.items()
                    if any(r['table'] == site['table'] for r in rows)),
                'A reachable receiver still requires compilation')
    return dict(batch, compiler_requests=requests, retained_receiver_targets=sorted(pending))


CONSTRUCTORS = _load('original-constructor-stop-batch')


def prepare_constructor(sources, selection, linked, model, captures, observation, receipt, *, max_methods=512):
    """Resolve a constructor stop from first-write evidence, independently of ordinary diagnostic rows."""
    context = observation['original_Context']
    require(observation['verified'] and observation['natural_termination'] and not observation['timed_out']
            and observation['process_exit'] == 70 and observation['Main_stages'] == [1, 1, 0]
            and observation['first_diagnostic_row'] == observation['main_source_row'] == 0
            and observation['context_row_drops'] == 0 and context['kind'] == 20 and context['PC'] == 0
            and all(linked[key] == observation[key] for key in ('actual_build', 'actual_PE')),
            'A matching constructor stop in the original Main is required')
    direct = CONSTRUCTORS.discover(sources, selection, linked, model, captures, max_methods=max_methods)
    target = direct['observed_constructor']
    require(context['UID'] == target['UID'] and not direct['deferred_UIDs'],
            'Independent constructor observations disagree or omit dependencies')
    record, = [r for r in model['rows'] if r['UID'] == target['UID']]
    # The constructor helper supplies a symbol and a method ID, never a diagnostic row.
    diagnostic = dict(kind='pending-constructor', row=None, canonical_symbol=record['symbol'],
                      linked_RVA=linked['known'][record['symbol']])
    stop = dict(verified=True, actual_build=linked['actual_build'], actual_PE=linked['actual_PE'],
                target=target, actual_observation=receipt, actual_execution=observation['execution'],
                original_Context=context, diagnostic=diagnostic, next_is_original_Java_Code_gap=True,
                next_source_kind='observed-original-constructor-stop',
                constructor_writes=direct['constructor_writes'], full_game_ready=False)
    batch = prepare(sources, selection, stop, max_methods=max_methods)
    require(batch['direct_method_ids'] == [m['UID'] for m in direct['original_method_roots']],
            'Different direct constructor dependency walk')
    batch.update(observed_constructor=target, constructor_writes=direct['constructor_writes'])
    return stop, batch
