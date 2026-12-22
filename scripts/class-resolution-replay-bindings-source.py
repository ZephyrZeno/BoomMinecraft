"""Join independently rechecked original replay sites into unqualified RLCM rows.

Shared CP labels retain every original caller/PC. This is build-time glue; it
does not grant a closed-loader-profile proof or emit a qualified runtime pool.
"""
import copy
import importlib.util
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BASE = module('resolution_replay_base', 'class-resolution-missing-source.py')
REPLAY = module('resolution_replay_reader', 'original-method-replay-source.py')
SOURCE = module('resolution_replay_assembly', 'batch-source.py')
FLOW = module('resolution_handler_flow', 'original-resolution-flow.py')


def _inventory(qualified, classes):
    need = BASE.require
    need(qualified.get('verified') is True and qualified.get('Source_only') is True
         and qualified.get('nominal_ids_unchanged') is True
         and qualified.get('complete_classpath_negative_proven') is False
         and qualified.get('unresolved_bridges_implemented') is False
         and qualified.get('method_machine_admitted') is False
         and qualified.get('actual_graph_installed') is False
         and qualified.get('full_game_ready') is False,
         'Independently rechecked, unadmitted original replay required')
    owners = {row['id']: row for row in classes}
    need(len(owners) == len(classes), 'Unique original Class owners required')
    methods = {row['UID']: row for row in qualified['original_methods']}
    need(len(methods) == len(qualified['original_methods']), 'Unique original replay methods required')
    return owners, methods


def project(qualified, classes):
    owners, methods = _inventory(qualified, classes)
    return _project(owners, methods, qualified['missing_class_call_sites'])


def _project(owners, methods, calls):
    need = BASE.require
    need(calls, 'At least one actual emitted original missing-Class call required')
    labels, sites, keys = {}, set(), set()
    for call in calls:
        uid, cid, pc = call['UID'], call['Class'], call['PC']
        need(uid in methods and cid in owners and methods[uid]['Class'] == cid
             and call['negative_proof_qualified'] is False, 'Original replay call ownership differs')
        method, owner, binding = methods[uid], owners[cid], call['binding']
        need(method['Class_SHA256'] == owner['origin']['sha256'] and uid in owner['method_ids'],
             'Original replay owner identity differs')
        need(binding['kind'] == 'missing_class_resolution' and binding['implemented'] is False
             and binding['caller_class'] == cid and binding['caller_method'] == uid
             and binding['label'] == call['label'], 'Actual missing-Class binding required')
        instructions = {ins['pc']: ins for ins in REPLAY.RAW.stream(bytes.fromhex(method['Code_hex']))}
        need(pc in instructions and instructions[pc]['opcode'] == binding['opcode']
             and REPLAY.constant_index(instructions[pc]) == binding['constant']
             and pc in method['emitted_PCs'], 'Original emitted missing-Class instruction required')
        name, loader = binding['protocol'], owner['origin']['loader']
        if 'resolution_path' in binding:
            path = REPLAY.dependency_path(binding, owner, owners)
            need(call.get('definition_path') == path and binding in method['bindings'],
                 'Unverified supertype dependency or changed class identity')
            loader = path[-1]['defining_loader']
        else:
            need('definition_path' not in call and
                 (binding['opcode'] not in FLOW.CLASS_OPERANDS or
                  (binding['descriptor'] == name and not any(c.get('name') == name for c in owners.values()))),
                 'Unexpected indirect class resolution')
        need(loader in BASE.LOADER_KEYS and isinstance(name, str) and name
             and not any(c in name for c in '.;[\0') and not name.startswith('/')
             and not name.endswith('/') and '//' not in name, 'Fixed builtin loader and scalar internal name required')
        key = BASE.LOADER_KEYS[loader], name
        fact = dict(class_id=cid, constant=binding['constant'], opcode=binding['opcode'],
                    descriptor=binding['descriptor'], initiating_loader_key=key[0], internal_name=name)
        if 'resolution_path' in binding:
            fact['definition_path'] = path
        label = call['label']
        need(label not in labels or labels[label]['target'] == fact,
             'Shared missing-Class label has contradictory source facts')
        if label not in labels: labels[label] = dict(target=fact, original_sites=[])
        site_key = uid, pc, label
        need(site_key not in sites, 'Duplicate original missing-Class call site')
        sites.add(site_key)
        labels[label]['original_sites'].append(dict(UID=uid, PC=pc, Class_SHA256=method['Class_SHA256'],
                                                   Code_SHA256=method['Code_SHA256']))
        keys.add(key)
    rows, units = [], []
    for loader, name in sorted(keys):
        internal = name.encode('utf-16-le', errors='surrogatepass')
        binary = name.replace('/', '.').encode('utf-16-le', errors='surrogatepass')
        a = [int.from_bytes(internal[i:i+2], 'little') for i in range(0, len(internal), 2)]
        b = [int.from_bytes(binary[i:i+2], 'little') for i in range(0, len(binary), 2)]
        need(0 < len(a) == len(b) <= 65535, 'RLCM name length differs')
        at = len(units); units.extend(a); bt = len(units); units.extend(b)
        rows.append(dict(internal_name=name, binary_name=name.replace('/', '.'),
                         internal_offset=at, internal_length=len(a), binary_offset=bt, binary_length=len(b),
                         initiating_loader_key=loader, negative_proof_qualified=0, source_epoch=0,
                         negative_proof_SHA256=None, reserved=0))
    by_key = {(r['initiating_loader_key'], r['internal_name']): i for i, r in enumerate(rows)}
    lines = ['option casemap:none', 'EXTERN ' + BASE.SERVICE + ':PROC', 'EXTERN ' + BASE.POOL + ':BYTE', '.code']
    shims = []
    for label, value in sorted(labels.items()):
        target = value['target']; index = by_key[target['initiating_loader_key'], target['internal_name']]
        lines += ['PUBLIC ' + label, label + ' PROC', ' lea rdx,' + BASE.POOL,
                  ' mov r8d,' + str(index), ' mov r9d,' + str(target['initiating_loader_key']),
                  ' jmp ' + BASE.SERVICE, label + ' ENDP']
        shims.append(dict(label=label, row=index, target=target,
                          original_sites=sorted(copy.deepcopy(value['original_sites']), key=lambda r: (r['UID'], r['PC'])),
                          preserves_caller_Context=True, tail_jump=True))
    lines.append('END')
    plan = dict(schema='original_replay_missing_Class_bindings_v1', verified=True, Source_only=True,
                service=BASE.SERVICE, pool_symbol=BASE.POOL, rows48=rows, UTF16_units=units, shims=shims,
                actual_original_call_sites=len(sites), shared_labels_preserve_all_sites=True,
                closed_source_profile_qualified=0, pool_source_epoch=0, pool_data_ASM_generated=False,
                production_profile_bound=False, negative_proof_qualified=False, actual_graph_installed=False,
                full_game_ready=False)
    return plan, '\n'.join(lines) + '\n'


def _paired_inventory(qualified, machine, classes):
    need = BASE.require
    owners, methods = _inventory(qualified, classes)
    if qualified['missing_class_call_sites']:
        project(qualified, classes)
    need(not qualified['failed_methods'] and machine['verified'] is True
         and machine['complete_COFF_equal'] is True and machine['linked'] is False
         and machine['executed'] is False and machine['actual_graph_installed'] is False,
         'Expected independently assembled, unlinked replay')
    units = {u['UID']: u for u in machine['units']}
    need(len(units) == len(machine['units']) and units.keys() == methods.keys(),
         'Replay object inventory differs')
    sites = {}
    for call in qualified['missing_class_call_sites']:
        sites.setdefault(call['UID'], []).append(call)
    return owners, methods, units, sites


def _batches(pairs, classes):
    methods, units, sites, labels = {}, {}, {}, {}
    owners = None
    for replay, machine in pairs:
        owners, part, objects, calls = _paired_inventory(replay, machine, classes)
        BASE.require(methods.keys().isdisjoint(part), 'Overlapping replay batches')
        methods.update(part)
        units.update(objects)
        sites.update(calls)
        for group in calls.values():
            for call in group:
                binding = call['binding']
                name = binding['label']
                identity = (binding['caller_class'], binding['constant'], binding['opcode'],
                            binding['protocol'], binding['descriptor'])
                BASE.require(labels.setdefault(name, identity) == identity, 'Conflicting shared resolution label')
    BASE.require(owners is not None, 'Original replay batches required')
    return owners, methods, units, sites


def project_batches(pairs, classes, read_assembly):
    """Produce one row per loader and name and one shim per shared import.

    Only actual emitted calls enter the plan. Retain their source locations
    across all batches. This never grants runtime classpath qualification.
    """
    owners, methods, units, sites = _batches(pairs, classes)
    calls = []
    for uid, unit in units.items():
        group = sites.get(uid, [])
        labels = {s for s in unit['imports'] if s.startswith('boom_batch_missing_class_')}
        BASE.require(labels == {row['label'] for row in group}, 'Resolution object imports differ')
        if not group:
            continue
        data = read_assembly(unit['assembly'])
        name = f'boom_m{uid}'
        BASE.require(unit['complete_COFF_equal'] is True and sorted(unit['exports']) == [name, name + '_body']
                     and REPLAY.sha(data) == unit['assembly']['digest']['sha256'] == methods[uid]['assembly_SHA256'],
                     'Different assembled resolution caller')
        FLOW.check_emission(methods[uid], group, data.decode('utf8').replace('\r\n', '\n'))
        calls.extend(group)
    return _project(owners, methods, calls)


def select_batches(selection, pairs, classes, known, read_assembly, *, sources):
    """Reconcile independently assembled batches in a single selection.

    A signature-only method may call a method from a later batch. Check every
    batch before selection so the result is independent of compilation order.
    """
    owners, methods, units, sites = _batches(pairs, classes)
    BASE.require(sources is not None, 'Original sources required')
    forwarders = {uid for uid, m in methods.items() if uid not in sites and m.get('deferred_types')
                  and uid not in selection['selected_methods']}
    return _select(selection, owners, methods, units, sites, known, read_assembly, sources, sorted(forwarders))


def select_replays(selection, qualified, machine, classes, known, read_assembly, *, sources=None,
                   reference_forwarders=()):
    """Keep every unresolved call visible when replacing an original rejection."""
    inventory = _paired_inventory(qualified, machine, classes)
    return _select(selection, *inventory, known, read_assembly, sources, reference_forwarders)


def _select(selection, owners, methods, units, sites, known, read_assembly, sources, reference_forwarders):
    need = BASE.require
    forwarders = selection.get('reference_forwarders', {}).copy()
    for uid in reference_forwarders:
        need(sources is not None and type(uid) is int and uid in methods and uid not in sites
             and uid not in forwarders and methods[uid].get('deferred_types'),
             'Expected a distinct replay with deferred references')
        sites[uid] = []
    need(sites, 'No resolution or reference replay to select')
    selected = selection['selected_methods'].copy()
    functions = selection['functions'].copy()
    handlers = selection.get('handler_data', {}).copy()
    frontiers = []
    pending = {f'boom_m{uid}': uid for uid in sites}
    # Initializer thunks reference the body directly. An explicitly requested
    # <clinit> can also have a rejection for the public method entry.
    pending.update({f'boom_m{uid}_body': uid for uid in sites if methods[uid]['name'] == '<clinit>'})
    seen_symbols = set()
    for row in selection['frontiers']:
        symbol = row['symbol']
        if row['kind'] != 'method' or symbol not in pending:
            frontiers.append(row)
            continue
        uid = pending[symbol]
        m, unit, cached = methods[uid], units[uid], row['method']
        cid, slot = m['Class'], m['declared_slot']
        need(symbol not in seen_symbols and uid not in selection['selected_methods']
             and 0 <= slot < len(owners[cid]['method_ids'])
             and owners[cid]['origin']['sha256'] == m['Class_SHA256']
             and owners[cid]['method_ids'][slot] == uid and row['class_id'] == cid
             and row['source_sha256'] == m['Class_SHA256'] and cached['id'] == uid
             and cached['name'] == m['name'] and cached['descriptor'] == m['descriptor']
             and cached['code_sha256'] == m['Code_SHA256'] == REPLAY.sha(bytes.fromhex(m['Code_hex']))
             and cached['stage'] == 'operand_verification' and cached['assembly_emitted'] is False
             and cached['assembly_unit'] is None, 'Original verifier rejection differs')
        seen_symbols.add(symbol)
        if uid in selected:
            continue
        symbol = f'boom_m{uid}'
        labels = {s['label'] for s in sites[uid]}
        imports = set(unit['imports'])
        need({s for s in imports if s.startswith('boom_batch_missing_class_')} == labels
             and labels.isdisjoint(known) and labels.isdisjoint(functions),
             'Missing-Class import inventory differs')
        assembly = read_assembly(unit['assembly'])
        spans = SOURCE.procedure_spans(assembly)
        need(unit['complete_COFF_equal'] is True and unit['assembly']['digest']['sha256']
             == m['assembly_SHA256'] == REPLAY.sha(assembly)
             and sorted(unit['exports']) == sorted(spans) == [symbol, symbol + '_body']
             and functions.keys().isdisjoint(spans),
             'Replayed procedure or paired object differs')
        pending_calls = set()
        need(sources is not None or not m['original_handlers'], 'Original handler sources required')
        if sources is not None:
            need(uid not in handlers, 'Unexpected existing exception table')
            text = assembly.decode('utf8').replace('\r\n', '\n')
            complete_reference = not sites[uid] and bool(m['access'] & 8 or m['bindings'])
            if sites[uid]:
                FLOW.check_emission(m, sites[uid], text)
                if m['original_handlers']:
                    handlers[uid] = FLOW.handler_table(sources, owners[cid], m, text)
                else:
                    FLOW.original_code(sources, owners[cid], m)
            else:
                need(selection['selected_classes'].get(cid, {}).get('source_sha256') == m['Class_SHA256']
                     and symbol not in known and symbol + '_body' not in known,
                     'Forwarder requires a selected class and an unbound method')
                if m['access'] & 8:
                    check = FLOW.check_static_forwarder
                elif complete_reference:
                    check = FLOW.check_instance_forwarder
                else:
                    check = FLOW.check_reference_forwarder
                forwarders[uid] = check(sources, owners[cid], m, text, imports)
                if complete_reference and m['original_handlers']:
                    handlers[uid] = FLOW.handler_table(sources, owners[cid], m, text)
            roots = FLOW.roots([unit], known)
            # The final check requires every pending peer to be selected in this transaction.
            need(set(roots['classes']) <= selection['selected_classes'].keys()
                 and all(target in selected or target in sites for target in roots['methods']),
                 'Unselected replay class or method')
            pending_calls = set(roots['calls'] + roots['literals'])
            need(sites[uid] or complete_reference or not pending_calls,
                 'Direct reference replay has pending call adapters')
            unprovided = pending_calls - functions.keys() - selection.get('selected_class_sites', {}).keys()
            if sites[uid] or complete_reference:
                frontiers.extend(FLOW.unresolved_calls(m, text, unprovided, complete_reference=complete_reference))
        for name in imports - labels - known - pending_calls:
            if sources is not None and re.fullmatch(r'boom_(?:class|m)\d+', name):
                continue  # Already checked against the selected class and method maps.
            field = re.fullmatch(r'boom_s(\d+)_(\d+)', name)
            need(field and any(f['index'] == int(field[2]) for f in
                               selection['selected_classes'].get(int(field[1]), {}).get('fields', [])),
                 'Additional replay dependency requires selection: ' + name)
        for name, (start, stop) in spans.items():
            functions[name] = assembly[start:stop].decode('utf8').replace('\r\n', '\n')
        selected[uid] = dict(class_id=cid, source_sha256=m['Class_SHA256'], code_sha256=m['Code_SHA256'],
                             name=m['name'], descriptor=m['descriptor'])
        for site in sites[uid]:
            binding = site['binding']
            need(binding in m['bindings'] and site['label'] ==
                 f"boom_batch_missing_class_{cid}_{binding['constant']}_{binding['opcode']}",
                 'Emitted replay binding differs')
            frontiers.append(dict(kind='missing_class_resolution', symbol=site['label'],
                                  class_id=cid, source_sha256=m['Class_SHA256'], UID=uid, PC=site['PC'],
                                  binding=copy.deepcopy(binding), negative_proof_qualified=False,
                                  reason='Missing class requires independent classpath verification'))
    need(all(uid in selected and uid not in selection['selected_methods'] for uid in sites),
         'Expected an original rejection for every replayed method')
    result = dict(selection, selected_methods=selected, functions=functions, frontiers=frontiers)
    if forwarders:
        result['reference_forwarders'] = forwarders
    if handlers:
        result['handler_data'] = handlers
    return result
