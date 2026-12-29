"""Build unlinked x64 call entries and retain the complete receiver dependency frontier."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


spec = spec_from_file_location('demand_adapters_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
R = B._load('boom-aot-registration')
F = R.Q
READY = B._load('original-ready-batch')
A = READY.ADAPTERS
read, checked, require = B.read, B.checked, B.require


def candidates(methods, units, missing, dynamic=None):
    names = sorted(k for k in missing if k.startswith('boom_batch_call_'))
    if not names:
        return [], []
    rows, positions = A.requests(methods, names)
    supported, deferred = [], []
    for name in names:
        callers = {u['UID'] for u in units if name in u['imports']}
        require(callers and callers == rows[name]['callers'], 'Call sites and COFF callers differ')
        identity = rows[name]['identity']
        site = (dynamic or {}).get(name)
        if identity['opcode'] == 186 and site and site.get('string_concat') is True:
            # Only the original BootstrapMethods entry and matching CALL relocations can identify concat.
            observed = sorted((p['caller'], p['PC']) for p in site['positions'])
            emitted = sorted((p['caller'], p['PC']) for p in positions if p['label'] == name)
            require(observed and observed == emitted and {uid for uid, _ in observed} == callers
                    and (site['class_id'], site['constant']) == (identity['caller_class'], identity['constant'])
                    and site['bootstrap']['owner'] == A.CONCAT.V.OWNER
                    and A.CONCAT.V.BOOTSTRAPS.get(site['bootstrap']['name']) == site['bootstrap']['descriptor'],
                    'Different original concat call sites')
            supported.append(name)
        elif identity['opcode'] in (182, 185):
            supported.append(name)
        else:
            deferred.append(dict(label=name, identity=identity, callers=sorted(callers),
                                 positions=[p for p in positions if p['label'] == name]))
    return supported, deferred


def include_callers(selection, methods, units, classes):
    """Expose paired caller identities for source checks only. Nothing is installed here."""
    active = selection['selected_methods'].copy()
    by_id = {u['UID']: u for u in units}
    require(len(by_id) == len(units) == len(methods), 'Expected one machine unit per caller')
    for row in methods:
        uid, cid = row['UID'], row['Class']
        cls = classes[cid]
        require(str(uid) not in active and uid in by_id and by_id[uid]['complete_COFF_equal']
                and row['assembly_SHA256'] == by_id[uid]['assembly']['digest']['sha256']
                and cls['id'] == cid and cls['method_ids'][row['declared_slot']] == uid
                and cls['origin']['sha256'] == row['Class_SHA256'], 'Mismatched original caller identity')
        active[str(uid)] = dict(class_id=cid, name=row['name'], descriptor=row['descriptor'],
                                source_sha256=row['Class_SHA256'], code_sha256=row['Code_SHA256'])
    return dict(selection, selected_methods=active)


def receiver_data(sources, selection, plan, prefix, namespace):
    changes = plan['additions']
    sites = changes.get('selected_dispatch_sites', {})
    if not sites:
        require(not plan['dispatch_data'] and not plan['retained_tables'], 'Unexpected clone dispatch')
        return None
    new = changes.get('selected_dispatch_tables', {})
    if any(table['array_target'] is not None for table in new.values()):
        return dict(deferred='array_receiver_extension')
    retained = {key: selection['selected_dispatch_tables'][key] for key in plan['retained_tables']}
    projection = dict(verified=True, sites=sites, tables={**retained, **new}, exports=sorted(sites),
                      retained_tables=sorted(map(int, retained)), inputs=plan['inputs'],
                      receiver_pruning=False, **B.FLAGS)
    tables = F.DISPATCH.project_tables(sources, selection, projection, prefix, namespace, checked=checked)
    require(tables['new_tables'] == sorted(map(int, new)), 'Incomplete receiver table coverage')
    return tables


def constraints(plan):
    """Keep the checked per-site constraints separate from the extended type tables."""
    proof = plan['dispatch_data']
    parts, imports, exports = [], set(), []
    for label, site in sorted(plan['additions']['selected_dispatch_sites'].items()):
        name = 'boom_batch_vconstraints_' + label
        fragment = A.T.D.constraint_source(site).replace(name + ' ', f'PUBLIC {name}\n{name} ', 1)
        require(name in proof['exports'] and proof['assembly'].count(fragment) == 1,
                'Missing or duplicate receiver constraint')
        parts.append(fragment)
        exports.append(name)
        imports.update('boom_t' + str(site['dispatch'][k]) for k in ('symbolic_owner', 'receiver_constraint'))
    header = 'option casemap:none\n' + ''.join(f'EXTERN {n}:BYTE\n' for n in sorted(imports))
    return dict(assembly=header + '\n'.join(parts) + '\nEND\n', imports=sorted(imports), exports=exports)


def distinct_inputs(refs):
    """Verify one file per path, never discard a disagreement between recorded digests."""
    unique = {}
    for ref in refs:
        require(unique.setdefault(ref['path'], ref) == ref, 'Conflicting dispatch input identities')
    return list(unique.values())


def project(sources, selection, methods, units, names, prefix, namespace):
    plan = A.select(sources, selection, methods, names)
    plan['inputs'] = distinct_inputs(plan['inputs'])
    for role in ('dispatch_data', 'concat_data'):
        if plan[role]:
            plan[role]['inputs'] = distinct_inputs(plan[role]['inputs'])
    tables = receiver_data(sources, selection, plan, prefix, namespace)
    if tables and 'deferred' in tables:
        return tables
    # Carry every unselected target into the candidate object as a real import.
    # The normal ready/install path must still reject any unresolved import.
    pending = (plan['dispatch_data'] or {}).get('unselected_target_UIDs', [])
    calls = READY._adapter_assembly(plan, methods, units, sources.summary['string_concat'], pending)
    require(calls['exports'] == names, 'Different call sites selected')
    sources_by_role = {'calls': calls}
    if plan['concat_data']:
        sources_by_role['concat'] = plan['concat_data']
    if tables:
        sources_by_role['constraints'] = constraints(plan)
        if tables['new_tables']:
            sources_by_role['tables'] = tables
    return dict(plan=plan, tables=tables, sources=sources_by_role)


def callback_context(build, inventory, sources, ml):
    audit = read(build['callback_audit'])
    record = read(read(audit['metadata'])['source'])
    require(audit['verified'] and record['namespace'] == audit['namespace'] and record['assembler'] == ml,
            'Different callback source or assembler')
    previous = F.PATCH.restore(read(record['selection']), read=lambda ref: F.PATCH.restore(read(ref), read=read))
    namespace = read(audit['namespace'])
    prefix = R.original_domain(sources, namespace, inventory)
    return audit['namespace'], record['selection'], previous, namespace, prefix


def installed_context(build, inventory, sources, ml):
    """Replay the installed changes together. The old callback alone omits new methods and tables."""
    image = B._load('boom-aot-demand-image')
    members = B._load('boom-aot-demand-members')
    _, case, proposal, parent = image.installed_inputs(build)
    roots = read(case['demand_roots'])
    audit = read(parent['callback_audit'])
    record = read(read(audit['metadata'])['source'])
    factory = read(proposal['factory'])
    dispatch = read(factory['dispatch'])
    require(all(r['verified'] for r in (roots, audit, record, factory))
            and roots['proposal'] == case['expansion']['proposal'] and roots['observation'] == case['observation']
            and roots['previous_namespace'] == audit['namespace'] == record['namespace'] == dispatch['namespace']
            and proposal['assembler'] == record['assembler'] == ml and not dispatch['receiver_pruning']
            and case['inventory'] == read(build['translation'])['inventory']
            and read(case['inventory']) == inventory, 'Different installed dispatch generation')
    namespace = members.D.restore(read(roots['previous_namespace']), read(roots['namespace_delta']))
    members.D.exact_group(factory['group'], proposal, namespace)
    for unit in [proposal['pack'], *dispatch['units'], *factory['group']['units']]:
        require(build['objects'].count(unit['object']) == 1, 'Detached method or dispatch provider')
        image.verify_pair(unit, ml)
    prefix = R.original_domain(sources, namespace, inventory)
    selection, *_ = members.selected_methods(sources, inventory, case, parent, record, proposal, factory)
    # These references describe how to restore the current namespace and selection, including the delta.
    return case['demand_roots'], build['demand_audit'], selection, namespace, prefix


def context(build, inventory, sources, ml):
    if 'record_audit' in build:
        build = B._load('boom-aot-demand-cache').method_origin(build)
    loader = installed_context if 'demand_audit' in build else callback_context
    result = loader(build, inventory, sources, ml)
    summary = sources.summary['dispatch']
    checked(summary['index'])
    sources.summary['dispatch'] = A.T.D.IndexedSummary(summary)
    checked(summary['index'])
    return result


def prepare(output, build, sources, context, methods, pairs, banks, ml, lookup=None, dynamic=None):
    units = pairs['units']
    require(pairs['complete_COFF_equal'], 'Incomplete demand caller batch')
    names, deferred = candidates(methods, units, pairs['absent_imports'], dynamic)
    pending = dict(absent_imports=pairs['absent_imports'], diagnostic_imports=pairs['diagnostic_imports'],
                   retire=pairs['diagnostic_replacements_required'], all_imports_resolved=pairs['all_imports_resolved'])
    if not names:
        return dict(status='no_dispatch', deferred_calls=deferred, closure=pending, **B.FLAGS)
    ns_ref, selection_ref, previous, namespace, prefix = context
    selection = include_callers(previous, methods, units, sources.classes)
    with sources.archive_scope():
        result = project(sources, selection, methods, units, names, prefix, namespace)
    if 'deferred' in result:
        return dict(status=result['deferred'], deferred_calls=deferred, deferred_dispatch=names,
                    closure=pending, **B.FLAGS)
    additions = [F.pair_adapter(output, role, src['assembly'], src['exports'], src['imports'], ml)
                 for role, src in result['sources'].items()]
    wanted = {name for unit in units + additions for key in ('exports', 'imports') for name in unit[key]}
    known, stops = lookup(wanted) if lookup else B.active_providers(build, banks, wanted)
    closure = F.dependencies(units, additions, known, stops)
    require(closure['retire'] == pairs['diagnostic_replacements_required']
            and {r['label'] for r in deferred} <= set(closure['absent_imports']),
            'Unexpected method or adapter diagnostic ownership')
    for ref in result['plan']['inputs']:
        checked(ref)
    return dict(status='dispatch_paired', namespace=ns_ref, selection=selection_ref,
                plan=result['plan'], tables=result['tables'], deferred_calls=deferred, units=additions,
                receiver_pruning=False, closure=closure, **B.FLAGS)
