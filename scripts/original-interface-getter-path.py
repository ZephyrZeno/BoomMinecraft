"""Rebuild virtual and interface field reads, preserving every original invocation."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('interface_getters_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = _load('original-dispatch-batch')
LINK = _load('original-initializer-dispatch')
READ = _load('original-int-getter-linked')
GROUP = _load('original-getter-group-linked')
require = GROUP.require


def selected_invocations(cls, raw, caller, selected, site):
    """Recover all calls at a selected virtual or interface site, including indexed reads."""
    opcode = site['opcode']
    require(opcode in (182, 185) and site['caller_class'] == cls['id']
            and site['class_sha256'] == cls['origin']['sha256'] and caller in site['caller_methods'],
            'Unexpected dispatch owner or caller')
    member = raw.member(site['constant'])
    require(member and member['descriptor'] == site['descriptor']
            and member['interface'] is (opcode == 185), 'Changed invocation member')
    parameters = READ.FIELDS.IR.descriptor(member['descriptor'])['parameters']
    # invokeinterface counts the receiver and JVM argument slots. Arrays and
    # references take one slot even when the array holds long or double values.
    slots = 1 + sum(2 if p in ('Long', 'Double') else 1 for p in parameters)
    require('Void' not in parameters and slots <= 255, 'Invalid invocation parameters')
    return _invocations(cls, raw, caller, selected, site, {}, slots=slots)


def _invocations(cls, raw, caller, selected, site, bodies, *, slots=1):
    """Read each selected method once, even if it uses multiple method constants."""
    if caller not in bodies:
        require(cls['method_ids'].count(caller) == 1, 'Missing or duplicate getter caller')
        body = raw.code(raw.methods[cls['method_ids'].index(caller)])['bytes']
        require(selected['class_id'] == cls['id'] and selected['source_sha256'] == site['class_sha256']
                and sha256(body).hexdigest() == selected['code_sha256'], 'Selected caller identity differs')
        bodies[caller] = list(READ.FIELDS.IR.stream(body))
    opcode, cp = site['opcode'], site['constant']
    if opcode == 185:
        matches = [r for r in bodies[caller] if r['opcode'] == opcode
                   and r['operand']['Interface']['constant'] == cp]
        require(all(r['operand']['Interface']['count'] == slots for r in matches), 'Wrong interface argument count')
    else:
        matches = [r for r in bodies[caller] if r['opcode'] == opcode and r['operand']['Constant'] == cp]
    require(matches, 'Expected the original invocation')
    return matches


def project(sources, selection, stop, request, prefix, namespace):
    """Rebuild every selected caller of the requested field readers including adjacent virtual calls."""
    witness = GROUP.BATCH.invocation(stop)
    require(witness is not None, 'Missing getter instruction')
    context, location = witness
    host, op = location['original'], location['operation']
    uid, owner, target = host['UID'], host['ClassID'], stop['target']['UID']
    opcode = op['opcode']
    interface = opcode == 185
    require(stop['verified'] and request['verified'] and not request['calls']
            and not selection['dispatch_rows_pruned'] and not request['dispatch_rows_pruned']
            and request['observed_getter'] == target and request['getter_sources'] and opcode in (182, 185)
            and (uid, op['pc']) == (context['UID'], context['PC']),
            'Expected a traced field reader invocation')
    cp = op['operand']['Interface']['constant'] if interface else op['operand']['Constant']
    label = f'boom_batch_call_{owner}_{cp}_{opcode}'
    selected = selection['selected_methods']
    sites = selection['selected_dispatch_sites']
    anchor = sites[label]
    scope = anchor['dispatch']['symbolic_owner']
    cls = sources.classes[owner]
    raw = sources.raw(cls)
    require(cls['id'] == owner and cls['origin']['sha256'] == host['origin']['sha256']
            and str(uid) in selected
            and raw.member(cp) == location['member'] and location['member']['interface'] is interface
            and selected[str(uid)]['code_sha256'] == host['Code_SHA256'],
            'Original caller or member changed')

    # Derive eligible sites independently of the recorded PC lists. Several
    # receivers may share a call, and one constant may occur in multiple methods.
    readers = request['getter_sources']
    ids = [reader['root']['UID'] for reader in readers]
    require(ids == request['direct_method_ids'] and ids[0] == target and len(set(ids)) == len(ids),
            'Changed or duplicate field readers')
    scopes = {scope} if interface else GROUP.BATCH.virtual_scopes(readers, uid, op['pc'])
    expected = {i: [] for i in ids}
    retained, originals, bodies, positions = {}, {}, {}, {}
    for name, site in sites.items():
        if (site['caller_class'], site['opcode']) != (owner, opcode) or site['diagnostic'] is not None:
            continue
        site_owner = site['dispatch']['symbolic_owner']
        if site_owner not in scopes:
            continue
        targets = []
        for reader in readers:
            root = reader['root']
            receiver = root['ClassID']
            if GROUP.BATCH._target(selection, name, site, receiver, opcode) != root['UID']:
                continue
            # The virtual route must resolve to the original declared method.
            # An interface route can have different declarations and implementations.
            if not interface:
                slot = site['dispatch']['resolved_index']
                declaration = sources.classes[site_owner]
                require(type(slot) is int and 0 <= slot < len(declaration['method_ids'])
                        and declaration['method_ids'][slot] == root['UID'],
                        'Virtual getter declaration differs from the resolved slot')
            targets.append(root['UID'])
        if not targets:
            continue
        constant = site['constant']
        member = raw.member(constant)
        require(site['class_sha256'] == cls['origin']['sha256'] and member['interface'] is interface
                and member['descriptor'] == site['descriptor'] and member['owner'] == sources.classes[site_owner]['name']
                and all((r['root']['name'], r['root']['descriptor']) == (member['name'], member['descriptor'])
                        for r in readers if r['root']['UID'] in targets),
                'Different getter member or source class')
        for caller in site['caller_methods']:
            if str(caller) not in selected:
                continue
            matches = _invocations(cls, raw, caller, selected[str(caller)], site, bodies)
            for r in matches:
                key = caller, r['pc']
                require(key not in positions, 'Repeated original getter invocation')
                positions[key] = dict(caller=caller, PC=r['pc'], end_PC=r['next'], label=name,
                                      table=site['table'], incoming=True, outgoing=False)
            evidence = dict(caller=caller, PCs=[r['pc'] for r in matches], label=name, table=site['table'])
            for i in targets:
                expected[i].append(evidence)
            retained[name] = site
            table = str(site['table'])
            originals[table] = selection['selected_dispatch_tables'][table]
    require(readers[0]['root']['ClassID'] == stop['target']['ClassID']
            and op in bodies.get(uid, []) and (uid, op['pc']) in positions
            and any(e['caller'] == uid and e['label'] == label for e in expected[target])
            and all(expected[i] and row['sites'] == expected[i] for i, row in zip(ids, readers, strict=True)),
            'Getter does not cover the exact shared call sites')
    added, inputs = DISPATCH._new_interfaces(sources, originals, retained, prefix, namespace)
    tables = DISPATCH._extended_tables(originals, added)
    require(not any(row['target'] in expected for rows in added.values() for row in rows),
            'Generated target aliases an original field reader')
    hosts = [dict(UID=i, emitted_PCs=[r['pc'] for r in bodies[i]]) for i in sorted(bodies)]
    anchor_key = str(anchor['table'])
    return dict(calls=[positions[key] for key in sorted(positions)], sites=retained, tables=tables,
                original_table=originals[anchor_key], original_tables=originals, hosts=hosts,
                host=next(h for h in hosts if h['UID'] == uid), generated_rows=added.get(anchor_key, []),
                generated_by_table=added, inputs=inputs, execution_inferred=False)


def _linked_calls(image, symbols, plan, caller_assembly):
    """Bind each invocation to the method that owns its trace and unwind frame."""
    hosts = plan['hosts']
    owners = {host['UID'] for host in hosts}
    require(owners and len(owners) == len(hosts) and owners == {r['caller'] for r in plan['calls']},
            'Ambiguous interface caller set')
    if isinstance(caller_assembly, str):
        caller_assembly = {uid: caller_assembly for uid in owners}
    require(caller_assembly.keys() == owners, 'Missing or extra interface caller assembly')
    calls = []
    for host in hosts:
        uid = host['UID']
        steps = [row for row in plan['calls'] if row['caller'] == uid]
        calls.extend(READ.STEPS.verify(image, symbols, dict(runtime_functions=image.frames),
                                       host, caller_assembly[uid], steps))
    return calls


def verify(image, symbols, plan, caller_assembly, material, assembly, methods, fields, entries, stop, request,
           *, layouts=None):
    """Check the retained callers, the new entries and every row of each runtime table."""
    require(material['verified'] and not plan['execution_inferred'], 'Unverified getter object')
    calls = _linked_calls(image, symbols, plan, caller_assembly)
    sites = plan['sites']
    invokes = [dict(c, opcode=sites[c['label']]['opcode'], constant=sites[c['label']]['constant'])
               for c in calls]
    adapters = LINK.ADAPTERS.verify(image, symbols, invokes, sites)
    dispatch = LINK.ENTRIES.TABLES.verify_linked(image, symbols, plan['tables'], plan['sites'])
    frames = {lo: hi for lo, hi, _ in material['runtime_functions']}
    require(len(frames) == len(material['runtime_functions'])
            and set(fields) == {str(m['UID']) for m in methods}, 'Ambiguous frame or field set')
    readers = {}
    for method in methods:
        uid = method['UID']
        LINK.ENTRIES.instance_entry(image, symbols, uid, method['access'], frames)
        field = fields[str(uid)]
        reader = READ.verify(image, symbols, material, method, assembly, field)
        readers[str(uid)] = dict(plan=field, reader=reader)
    paths = dict(calls=calls, adapters=adapters, dispatch=dispatch, execution_inferred=False)
    linked = dict(verified=True, calls=paths, entries=entries, readers=readers, execution_inferred=False)
    group = GROUP.verify(stop, request, methods, plan, linked, layouts=layouts)
    return dict(linked, group=group)
