"""Collect original Code from a virtual call and the observed implementation's virtual calls.

The original receiver tables determine which implementations can be requested.
Collect each implementation once, preserve all receiver and error rows and
leave target selection to the generated runtime. This is a compiler input.
"""
from pathlib import Path
import importlib.util


path = Path(__file__).with_name('original-entry-interface-batch.py')
spec = importlib.util.spec_from_file_location('original_virtual_reader', path)
I = importlib.util.module_from_spec(spec)
spec.loader.exec_module(I)
V, require = I.V, I.require


def _object_target(selection, owner, raw, method, uid):
    """Match an existing array dispatch target to its original Object declaration."""
    origin = owner['origin']
    if owner['name'] != 'java/lang/Object' or origin['loader'] != 'bootstrap':
        return False
    signature = method['name'], method['descriptor']
    if signature == ('hashCode', '()I'):
        native = selection.get('selected_runtime_provider_natives', {}).get(str(uid))
        return (method['access'] == 0x101 and raw.code(method) is None
                and origin.get('source_id') == 'jdk:java.base'
                and str(uid) not in selection['selected_methods']
                and native == dict(method=uid, class_id=owner['id'], class_sha256=origin['sha256'],
                                   owner=owner['name'], name=method['name'], descriptor=method['descriptor'],
                                   loader=origin['loader'], source_id=origin['source_id'],
                                   access=method['access'], operation=0))
    if signature not in (('toString', '()Ljava/lang/String;'), ('equals', '(Ljava/lang/Object;)Z')):
        return False
    selected = selection['selected_methods'].get(str(uid))
    return (selected is not None and selected['class_id'] == owner['id']
            and selected['source_sha256'] == origin['sha256']
            and (selected['name'], selected['descriptor']) == signature)


def _inherited_owner(sources, symbolic, member, caller, *, allow_final=False, dispatch=None, hierarchy=None):
    """Find the first class declaration without changing the symbolic receiver."""
    cls, seen = symbolic, set()
    if hierarchy is None:
        hierarchy = []
    package = (caller['origin']['loader'], caller['Class'].rpartition('/')[0])
    same_package = True
    while cls is not None:
        origin = cls['origin']
        require(cls['id'] not in seen and not origin.get('generated') and not cls['access'] & 0x200,
                'Expected an acyclic chain of original classes')
        seen.add(cls['id'])
        hierarchy.append(cls)
        same_package &= package == (origin['loader'], cls['name'].rpartition('/')[0])
        raw = sources.raw(cls)
        require(raw.name == cls['name'] and raw.access == cls['access']
                and len(raw.methods) == len(cls['method_ids']), 'Wrong superclass inventory')
        hits = [m for m in raw.methods if (m['name'], m['descriptor']) ==
                (member['name'], member['descriptor'])]
        if hits:
            flags = hits[0]['access']
            # Across packages, only accept a protected call on the caller's
            # own class. The original receiver constraint is checked below.
            visible = same_package or flags & 1 or (flags & 4 and caller['ClassID'] == symbolic['id'])
            require(len(seen) > 1 and len(hits) == 1 and visible
                    and not flags & 0xa and (allow_final or not flags & 0x10),
                    'Expected an accessible inherited virtual method')
            return cls
        if not raw.parent:
            break
        cls = sources.lookup(origin['loader'], raw.parent)
        require(cls and cls['name'] == raw.parent, 'Missing superclass')
    # Interface methods cannot be final. Resolve them at the virtual site,
    # where the original dispatch record and receiver table are available.
    if allow_final:
        return None
    return _interface_owner(sources, hierarchy, member, dispatch)


def _interface_owner(sources, hierarchy, member, dispatch):
    """Resolve the declaration used by a class Methodref (JVMS 5.4.3.3)."""
    parents, declarations, active = {}, {}, set()

    def visit(owner, name):
        interface = sources.lookup(owner['origin']['loader'], name)
        require(interface and interface['name'] == name and interface['access'] & 0x200
                and not interface['origin'].get('generated'), 'Missing original superinterface')
        uid = interface['id']
        require(uid not in active, 'Cyclic superinterface')
        if uid in parents:
            return parents[uid] | {uid}
        active.add(uid)
        raw = sources.raw(interface)
        require(raw.name == name and raw.access == interface['access']
                and len(raw.methods) == len(interface['method_ids']), 'Wrong superinterface inventory')
        hits = [m for m in raw.methods if (m['name'], m['descriptor']) ==
                (member['name'], member['descriptor'])]
        require(len(hits) <= 1, 'Duplicate interface declaration')
        if hits and not hits[0]['access'] & 0xa:
            flags = hits[0]['access']
            require(flags & 1 and not flags & 0x110, 'Invalid interface method')
            declarations[uid] = interface, bool(flags & 0x400)
        ancestors = set()
        for base in raw.interfaces:
            ancestors.update(visit(interface, base))
        active.remove(uid)
        parents[uid] = ancestors
        return ancestors | {uid}

    for cls in hierarchy:
        for name in getattr(sources.raw(cls), 'interfaces', ()):
            visit(cls, name)
    shadowed = set().union(*(parents[uid] for uid in declarations))
    concrete = [owner for uid, (owner, abstract) in declarations.items() if uid not in shadowed and not abstract]
    if concrete:
        require(len(concrete) == 1, 'Ambiguous inherited interface defaults')
        return concrete[0]
    # hierarchy.rs iterates the maximal candidates in ascending class ID order.
    # An abstract declaration identifies the slot, never a callable body.
    candidates = declarations.keys() - shadowed
    require(candidates and dispatch and not dispatch['interface']
            and dispatch['resolved_owner'] == min(candidates)
            and dispatch['symbolic_owner'] == dispatch['receiver_constraint'] == hierarchy[0]['id'],
            'Missing or inconsistent inherited interface declaration')
    return declarations[min(candidates)][0]


def check_abstract_dispatch(owner, method, code, uid, selected, table, *, caller=None, hierarchy=()):
    """Keep an abstract declaration out of both the Code set and concrete targets."""
    require(owner['access'] & 0x400 and method['access'] & 0x400
            and not method['access'] & (0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x100 | 0x800)
            and code is None and str(uid) not in selected,
            'Expected an uncompiled abstract declaration')
    if not method['access'] & 1:
        # A package-private declaration can be inherited within one runtime package.
        # The defining loader is part of that identity, even for identical class names.
        require(caller and len(hierarchy) > 1 and hierarchy[-1] == owner
                and not owner['access'] & 0x200
                and all(cls['origin']['loader'] == caller['origin']['loader']
                        and cls['name'].rpartition('/')[0] == caller['name'].rpartition('/')[0]
                        for cls in hierarchy), 'Package-private abstract method outside caller package')
    require(table and table['resolved_method'] == uid and not table['interface']
            and table['diagnostic'] is None and table['array_target'] is None
            and uid not in V._receivers(table).values()
            and all(r['target'] is not None or r['error'] for r in table['rows']),
            'Invalid receiver table for an abstract declaration')


def selected_inherited_final(sources, selected, caller, edge, *, pending=None):
    """Resolve a direct final call and optionally collect its original Java body."""
    ref = edge['member']
    require(edge['kind'] == 'inherited-or-special-resolution' and edge['opcode'] == 182
            and not ref['interface'], 'Expected an inherited class Methodref')
    symbolic = sources.lookup(caller['origin']['loader'], ref['owner'])
    require(symbolic and symbolic['name'] == ref['owner'], 'Missing symbolic receiver')
    hierarchy = []
    owner = _inherited_owner(sources, symbolic, ref, caller, allow_final=True, hierarchy=hierarchy)
    if owner is None:
        return None
    raw = sources.raw(owner)
    slot, = [i for i, m in enumerate(raw.methods)
             if (m['name'], m['descriptor']) == (ref['name'], ref['descriptor'])]
    flags = raw.methods[slot]['access']
    if not flags & 0x10:
        return None
    package = caller['origin']['loader'], caller['Class'].rpartition('/')[0]

    def local(cls):
        return (cls['origin']['loader'], cls['name'].rpartition('/')[0]) == package

    # An unrelated caller can also use a protected final through another
    # receiver when the complete class path is in the same runtime package.
    package_access = flags & 0x53f in (0x10, 0x14) and all(local(cls) for cls in hierarchy)
    require((symbolic['access'] & 1 or local(symbolic)) and (flags & 0x50f == 1 or package_access)
            and not ref['name'].startswith('<'), 'Expected an accessible final Java method')
    target, _, code = V.CALLS._method(sources, owner, slot, selected)
    uid = target['UID']
    require(code and owner['method_ids'].count(uid) == 1, 'Expected one original final implementation')
    record = dict(caller=caller['UID'], PC=edge['PC'], end_PC=edge['PC'] + 3, constant=edge['constant'],
                  symbolic_owner=symbolic['id'], resolved_owner=owner['id'], resolved_index=slot,
                  resolved_method=uid, label=f'boom_m{uid}',
                  class_sha256=owner['origin']['sha256'], code_sha256=target['Code_SHA256'])
    if package_access:
        record.update(resolved_access=flags, package_path=[cls['id'] for cls in hierarchy])
    if not target['already_selected_Code']:
        require(pending is not None and pending.setdefault(uid, target) == target,
                'Final implementation needs an original Code request')
        record['requires_code'] = True
    return record


def _site(sources, selection, cache, caller, raw, op, *, reuse_object_table=False, inherited=False):
    cp = op['operand']['Constant']
    label = f"boom_batch_call_{caller['ClassID']}_{cp}_182"
    member = raw.member(cp)
    site = cache.site_for(label, caller['UID']) if hasattr(cache, 'site_for') else cache.site(label)
    require(site['label'] == label and site['caller_class'] == caller['ClassID']
            and site['opcode'] == 182 and site['constant'] == cp
            and site['caller_methods'].count(caller['UID']) == 1
            and site['class_sha256'] == caller['origin']['sha256']
            and site['descriptor'] == member['descriptor'] and site['diagnostic'] is None
            and not member['interface'], 'Wrong original virtual call')
    host = sources.lookup(caller['origin']['loader'], caller['Class'])
    require(len(site['caller_methods']) == len(set(site['caller_methods'])),
            'Duplicate caller in virtual site')
    for uid in site['caller_methods']:
        require(uid in host['method_ids'], 'Caller belongs to another class')
        _, _, body = V.CALLS._method(sources, host, host['method_ids'].index(uid),
                                     selection['selected_methods'])
        require(body and any(ins['opcode'] == 182 and ins['operand']['Constant'] == cp
                for ins in V.CALLS.IR.stream(body['bytes'])), 'Caller lacks this virtual invocation')
    symbolic = sources.lookup(caller['origin']['loader'], member['owner'])
    dispatch = site['dispatch']
    require(symbolic and symbolic['id'] == dispatch['symbolic_owner']
            and not symbolic['access'] & 0x200 and not dispatch['interface'], 'Wrong symbolic class')
    hierarchy = []
    owner = (_inherited_owner(sources, symbolic, member, caller, dispatch=dispatch, hierarchy=hierarchy)
             if inherited else symbolic)
    require(owner['id'] == dispatch['resolved_owner'], 'Wrong declaring class')
    if inherited:
        require(dispatch['receiver_constraint'] == symbolic['id'], 'Wrong inherited receiver constraint')
    slot = dispatch['resolved_index']
    require(type(slot) is int and 0 <= slot < len(owner['method_ids'])
            and site['resolved_method'] == owner['method_ids'][slot], 'Wrong declaration slot')
    declaration = sources.raw(owner)
    method = declaration.methods[slot]
    require((method['name'], method['descriptor']) == (member['name'], member['descriptor'])
            and not method['access'] & 0xA, 'Wrong virtual declaration')
    table = cache.table(site['table'])
    require(table['id'] == site['table'] and table['resolved_method'] == site['resolved_method']
            and not table['interface'] and table['diagnostic'] is None,
            'Unexpected virtual receiver table')
    if inherited and method['access'] & 0x400:
        check_abstract_dispatch(owner, method, declaration.code(method), site['resolved_method'],
                                selection['selected_methods'], table, caller=host, hierarchy=hierarchy)
    current = selection['selected_dispatch_sites'].get(label)
    installed = selection['selected_dispatch_tables'].get(str(site['table']))
    require((current is None or (current == site and installed is not None))
            and (installed is None or table == installed), 'Retained dispatch differs from original')
    retained = None
    if table['array_target'] is not None:
        require(reuse_object_table and installed is not None
                and member['owner'] == owner['name']
                and table['array_target'] == site['resolved_method'] and table['array_error'] == 0
                and _object_target(selection, owner, declaration, method, table['array_target']),
                'Expected a retained Object table with its original array target')
        retained = dict(table=table['id'], rows=len(table['rows']), array_target=table['array_target'],
                        array_error=table['array_error'], linked_receiver_check_required=True)
    groups = {}
    for receiver, uid in V._receivers(table).items():
        if uid is not None:
            groups.setdefault(uid, []).append(receiver)
    result = dict(caller=caller['UID'], PC=op['pc'], site=label, table=site['table'],
                  member=member, site_selected=current is not None, table_selected=installed is not None,
                  groups=groups, error_rows=[r for r in table['rows'] if r['target'] is None])
    if owner['access'] & 0x200 and method['access'] & 0x400:
        result['abstract_interface_declaration'] = True
    if retained is not None:
        result['retained_object_table'] = retained
    if inherited:
        result['inherited'] = dict(symbolic_owner=symbolic['id'], resolved_owner=owner['id'],
                                   resolved_index=slot, resolved_method=site['resolved_method'])
    return result


def discover(sources, selection, stop):
    """Validate the observed target, then include one level of its virtual dependencies."""
    require(stop.get('verified') is True and stop.get('next_is_original_Java_Code_gap') is True
            and selection['dispatch_rows_pruned'] is False, 'Unpruned original stop required')
    cache = I._cache(sources)
    selected = selection['selected_methods']
    host = stop['caller']['original']
    target = stop['target']
    _, _, outer, host_code = V._original(sources, host, selected)
    _, _, inner, code = V._original(sources, target, selected)
    ctx = stop['original_Context']
    require(host['UID'] == ctx['UID'] and host['already_selected_Code']
            and not target['already_selected_Code']
            and stop['diagnostic']['canonical_symbol'] == 'boom_m' + str(target['UID']),
            'Unexpected virtual diagnostic')
    op = next((o for o in V.CALLS.IR.stream(host_code['bytes']) if o['pc'] == ctx['PC']), None)
    require(op and op == stop['caller']['operation'] and op['opcode'] == 182
            and outer.member(op['operand']['Constant']) == stop['caller']['member'],
            'Observed caller must contain this exact invokevirtual')
    sites = [_site(sources, selection, cache, host, outer, op)]
    require(sites[0]['site_selected'] and target['UID'] in sites[0]['groups'],
            'Observed method missing from original call')
    for op in V.CALLS.IR.stream(code['bytes']):
        if op['opcode'] != 182:
            continue
        edge, _ = V.CALLS._resolve(sources, selected, target, inner, op)
        if edge['kind'] == 'virtual-dispatch':
            sites.append(_site(sources, selection, cache, target, inner, op))
    wanted = {uid for site in sites for uid in site['groups']}
    owners = {}
    for cls in sources.classes:
        for slot, uid in enumerate(cls['method_ids']):
            if uid in wanted:
                require(uid not in owners, 'Ambiguous virtual target')
                owners[uid] = cls, slot
    require(owners.keys() == wanted, 'Missing virtual target')
    roots, evidence, methods = {}, [], {}
    for site in sites:
        signature = site['member']
        for uid, receivers in site.pop('groups').items():
            if uid not in methods:
                cls, slot = owners[uid]
                item, _, body = V.CALLS._method(sources, cls, slot, selected)
                methods[uid] = item, body
            item, body = methods[uid]
            require((item['name'], item['descriptor']) == (signature['name'], signature['descriptor'])
                    and not item['access'] & 0x40a, 'Invalid virtual implementation')
            status = 'request'
            if item['already_selected_Code']:
                status = 'selected'
            elif body is None:
                status = 'native'
            else:
                roots[uid] = dict(item, loader=item['origin']['loader'], owner=item['Class'])
            evidence.append(dict(caller=site['caller'], PC=site['PC'], site=site['site'],
                                 table=site['table'], UID=uid, receivers=receivers, status=status))
    first = roots.pop(target['UID'])
    return dict(verified=True, original_method_roots=[first, *roots.values()], sites=sites,
                dispatch_sources=evidence, source_only=True, compiled=False, linked=False,
                executed=False, actual_graph_installed=False, full_game_ready=False)
