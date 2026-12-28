"""Recognize original field setters and batch fluent calls at selected invokevirtual sites."""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'setter_' + name, Path(__file__).with_name('original-' + name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = _load('entry-call-batch')
READERS = _load('int-getter-batch')
require = CALLS.require


def writes(raw, method, *, conversion=None):
    """Recognize stores to this followed by return this. Keep getstatic as a live instruction."""
    return _writes(raw, method, conversion=conversion, returns_void=False)


def void_write(raw, method):
    """Recognize exactly this.field = argument followed by a void return."""
    return _writes(raw, method, conversion=None, returns_void=True)


def _writes(raw, method, *, conversion, returns_void):
    if method['access'] & 7 != 1 or method['access'] & 0x528 or method['name'].startswith('<'):
        return None
    code = raw.code(method)
    if not code or code['handlers'] or code['max_stack'] != 2:
        return None
    body = code['bytes']
    if returns_void:
        if (len(body) != 6 or body[0] != 42 or body[1] not in (27, 35, 43)
                or body[2] != 181 or body[-1] != 177):
            return None
    elif body[-2:] != b'\x2a\xb0' or len(body) not in ((10,) if conversion else (7, 9, 12)):
        return None
    ops = list(CALLS.IR.stream(body))
    if conversion:
        if [op['opcode'] for op in ops] != [42, 43, 184, 181, 42, 176]:
            return None
        # Keep the conversion as a real invokestatic between the argument and putfield.
        invoke = ops.pop(2)
        cp = invoke['operand']['Constant']
        member = raw.member(cp)
        if (conversion['kind'] != 'selected' or conversion['opcode'] != 184 or conversion['PC'] != invoke['pc']
                or conversion['constant'] != cp or conversion['member'] != member or member['interface']
                or member['name'].startswith('<')):
            return None
    stores = ops[:-1] if returns_void else ops[:-2]
    if len(stores) not in (3, 6):
        return None
    results = []
    argument = ''
    for offset in range(0, len(stores), 3):
        receiver, value, store = stores[offset:offset + 3]
        if receiver['opcode'] != 42 or store['opcode'] != 181:
            return None
        field = raw.member(store['operand']['Constant'])
        desc = field['descriptor']
        declared = [f for f in raw.fields if (f['name'], f['descriptor']) == (field['name'], desc)]
        if (field['owner'] != raw.name or 'interface' in field or len(declared) != 1
                or declared[0]['access'] & 0x58):
            return None
        opcode = value['opcode']
        reference = desc.startswith(('L', '[')) and READERS.GETTER.shape('()' + desc) is not None
        if conversion:
            argument = method['descriptor'].split(')', 1)[0][1:]
            if (not reference or not argument.startswith(('L', '['))
                    or READERS.GETTER.shape('()' + argument) is None
                    or member['descriptor'] not in (f'({argument}){desc}', f'(Ljava/lang/Object;){desc}')):
                return None
        elif opcode in (3, 4):
            if desc != 'Z':
                return None
        elif len(stores) != 3:
            return None
        elif (opcode, desc) in ((27, 'Z'), (27, 'I'), (35, 'F')) or (opcode == 43 and reference):
            argument = desc
        elif opcode == 178 and reference:
            source = raw.member(value['operand']['Constant'])
            if 'interface' in source or source['descriptor'] != desc:
                return None
        else:
            return None
        results.append(dict(PC=store['pc'], field=field, value_PC=value['pc'], value_opcode=opcode))
    if conversion:
        results[0]['conversion'] = conversion.copy()
    result = 'V' if returns_void else f'L{raw.name};'
    if (method['descriptor'] != f'({argument}){result}'
            or code['max_locals'] != 1 + bool(argument)):
        return None
    return results


def _inherited_receivers(sources, cls, slot, symbolic, rows):
    """Prove every listed receiver inherits the same public declaration without an override."""
    cid, uid = cls['id'], cls['method_ids'][slot]
    receivers = [r['receiver'] for r in rows]
    if (not all(type(i) is int and 0 <= i < len(sources.classes) for i in receivers)
            or len(set(receivers)) != len(rows) or cid not in receivers or symbolic not in receivers
            or any(r['target'] != uid or r['error'] != 0 for r in rows)
            or not cls['access'] & 1 or cls['access'] & 0x210):
        return False
    parent = sources.raw(cls)
    method = parent.methods[slot]
    loader = cls['origin']['loader']
    if (parent.name != cls['name'] or parent.access != cls['access']
            or sources.lookup(loader, parent.name) != cls or method['access'] & 7 != 1):
        return False
    signature = method['name'], method['descriptor']
    # Traverse the original superclass chain once per class. Nonpublic
    # subclasses must stay in the declaring package and defining loader.
    package = parent.name.rpartition('/')[0]
    proven = {cid}
    listed = set(receivers)
    for receiver in receivers:
        seen = set()
        while receiver not in proven:
            if receiver in seen or receiver not in listed:
                return False
            seen.add(receiver)
            child = sources.classes[receiver]
            if (not child or child['id'] != receiver or child['origin']['loader'] != loader
                    or child['origin'].get('generated') or child['origin'].get('transformed')
                    or child['access'] & 0x200 or sources.lookup(loader, child['name']) != child
                    or (not child['access'] & 1 and child['name'].rpartition('/')[0] != package)):
                return False
            raw = sources.raw(child)
            if (not raw.parent or raw.parent != child['superclass'] or raw.name != child['name']
                    or raw.access != child['access'] or len(raw.methods) != len(child['method_ids'])
                    or any((m['name'], m['descriptor']) == signature for m in raw.methods)):
                return False
            base = sources.lookup(loader, raw.parent)
            if not base or base['id'] not in listed or sources.classes[base['id']] != base or base['access'] & 0x10:
                return False
            receiver = base['id']
        proven.update(seen)
    return True


def _sites(selection, cls, pending, *, sources=None):
    """Accept inherited receivers only for setters with the original class files on hand."""
    cid = cls['id']
    result = {}
    for label, site in selection['selected_dispatch_sites'].items():
        uid = site.get('resolved_method')
        if site['opcode'] != 182 or site['diagnostic'] or uid not in pending:
            continue
        spec = site['dispatch']
        symbolic = spec['symbolic_owner']
        if (spec['interface'] or spec['resolved_owner'] != cid or spec['receiver_constraint'] != symbolic
                or type(symbolic) is not int or (sources is None and symbolic != cid)):
            continue
        slot = spec['resolved_index']
        require(type(slot) is int and 0 <= slot < len(cls['method_ids']) and cls['method_ids'][slot] == uid
                and label == site['label'] == f"boom_batch_call_{site['caller_class']}_{site['constant']}_182",
                'Wrong setter declaration or virtual site')
        table = selection['selected_dispatch_tables'][str(site['table'])]
        require(table['id'] == site['table'] and not table['interface'] and table['diagnostic'] is None
                and table['resolved_method'] == uid, 'Wrong setter dispatch table')
        if symbolic != cid or table['rows'] != [dict(receiver=cid, target=uid, error=0)]:
            if sources is None or not _inherited_receivers(sources, cls, slot, symbolic, table['rows']):
                continue
        result.setdefault(uid, []).append(label)
    return result


def expand(sources, selection, stop, request, limit):
    """Add peers in declaration order. Only the first method is an observed stop."""
    target = stop['target']
    uid, cid = target['UID'], target['ClassID']
    if (limit <= 1 or request['direct_method_ids'] != [uid] or request['pending_interface_targets']
            or target['origin'].get('transformed') or target['origin'].get('generated')):
        return None
    cls = sources.classes[cid]
    selected = selection['selected_methods']
    require(type(limit) is int and 1 <= limit <= 4096 and not selection['dispatch_rows_pruned']
            and not request['execution_inferred'] and cls['id'] == cid and cls['origin'] == target['origin']
            and cls['name'] == target['Class'] and len(set(cls['method_ids'])) == len(cls['method_ids'])
            and uid in cls['method_ids'] and str(uid) not in selected, 'Wrong original setter owner or selection')
    slot = cls['method_ids'].index(uid)
    first, raw, _ = CALLS._method(sources, cls, slot, selected)
    require(first == target, 'Setter stop differs from the original method')
    calls = request['calls']
    if len(calls) > 1:
        return None
    conversion = calls[0] if calls else None
    observed = writes(raw, raw.methods[slot], conversion=conversion)
    if not observed:
        return None
    if conversion:
        code = raw.code(raw.methods[slot])['bytes']
        invoke, = [op for op in CALLS.IR.stream(code) if op['opcode'] == 184]
        edge, pending_target = CALLS._resolve(sources, selected, first, raw, invoke)
        require(edge['kind'] == 'selected' and pending_target is None and dict(edge, caller=uid) == conversion,
                'Setter conversion differs from selected static method')
    witness = READERS.invocation(stop)
    if witness is None:
        return None
    position, location = witness
    op, host = location['operation'], location['original']
    if not op or op['opcode'] != 182:
        return None
    label = f"boom_batch_call_{host['ClassID']}_{op['operand']['Constant']}_182"
    diagnostics = set(selection['unprovided_diagnostic_symbols'])
    pending = [i for i in cls['method_ids'] if str(i) not in selected and f'boom_m{i}' in diagnostics]
    sites = _sites(selection, cls, set(pending), sources=sources)
    if label not in sites.get(uid, ()):
        return None
    anchor = selection['selected_dispatch_sites'][label]
    owner = sources.classes[anchor['dispatch']['symbolic_owner']]
    require((host['UID'], op['pc']) == (position['UID'], position['PC'])
            and host['UID'] in anchor['caller_methods'] and host['origin']['sha256'] == anchor['class_sha256']
            and location['member'] == dict(owner=owner['name'], name=target['name'],
                                          descriptor=target['descriptor'], interface=False),
            'Observed setter call differs from original instruction')
    roots, evidence = [], []
    for i in [uid, *(i for i in pending if i != uid and i in sites)]:
        if len(roots) == limit:
            break
        slot = cls['method_ids'].index(i)
        stores = observed if i == uid else writes(raw, raw.methods[slot])
        if not stores:
            continue
        item, _, _ = CALLS._method(sources, cls, slot, selected)
        labels = sorted(sites[i])
        require(all(selection['selected_dispatch_sites'][n]['descriptor'] == item['descriptor'] for n in labels),
                'Setter call descriptor differs from original declaration')
        roots.append(dict(item, owner=raw.name, loader=cls['origin']['loader']))
        evidence.append(dict(UID=i, sites=labels, writes=stores))
    if len(roots) < 2:
        return None
    require(roots[:1] == request['original_method_roots']
            and not request['additional_virtual_ids'] and not request['deferred_UIDs'],
            'Expected one fully resolved original setter')
    result = dict(request, original_method_roots=roots, direct_method_ids=[m['UID'] for m in roots],
                  setter_sources=evidence, observed_setter=uid)
    result['compiler_requests'] = READERS.REPLAY.requests(stop, result)
    return result
