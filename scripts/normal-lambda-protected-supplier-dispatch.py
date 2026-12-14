"""Reconstruct virtual calls made by bound, protected Suppliers.

Each table is scoped to one original hierarchy and one complete set of
generated classes. Recompute both after a transformation or loader change.
The runtime consumes the same Dispatch40 and Constraints16 as invokevirtual.
"""
import importlib.util
import json
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('bound_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


F = load('normal-lambda-protected-supplier-source')
D = load('instance-handle-dispatch-source')
C, require = F.F.C, F.require


def hierarchy(sources, host):
    """Cross-check the original superclass edges against runtime assignability."""
    root = host['id']
    children = {}
    for cls in sources.classes:
        children.setdefault(cls.get('superclass'), []).append(cls)
    pending, found = [host], set()
    while pending:
        parent = pending.pop()
        require(parent['id'] not in found, 'Cyclic or repeated receiver class')
        found.add(parent['id'])
        for child in children.get(parent['name'], []):
            resolved = sources.lookup(child['origin']['loader'], child['superclass'])
            require(resolved is not None, 'Unresolved superclass in the receiver hierarchy')
            if resolved['id'] == parent['id']:
                pending.append(child)
    runtime = {cls['id'] for cls in sources.classes if cls['id'] in sources.types
               and (root == cls['id'] or root in sources.types[cls['id']]['ancestors'])}
    require(found == runtime and root in found, 'Original and runtime receiver hierarchies differ')
    for cid in sorted(found):
        cls = sources.classes[cid]
        raw = sources.raw(cls)
        require((raw.name, raw.parent, raw.access) == (cls['name'], cls['superclass'], cls['access'])
                and not raw.access & 0x200, 'Original receiver Class declaration differs')
    return found


def check_generated(prefix, namespace, family):
    """Include ordinary, hidden and named holders, even ones without type rows."""
    records = (prefix['generated'] + namespace['all_slots'] + namespace['all_normal_additions']
               + namespace.get('all_named_additions', []))
    first = prefix['original_ranges']['types']
    require(sorted(g['type_id'] for g in records) == list(range(first, namespace['type_capacity'])),
            'Complete generated type interval required')
    for g in records:
        parent = g['class_mirror']['superclass']
        require(type(parent) is int and 0 <= parent < first and parent not in family
                and not family.intersection(g.get('type', {}).get('ancestors', [])),
                'Generated subtype or indirect generated superclass requires fresh resolution')
    return len(records)


def layout_candidates(sources, family):
    seen, eligible = set(), set()
    with D.A.checked(sources.summary['layouts']).open(encoding='utf8') as stream:
        for line in stream:
            row = json.loads(line)
            cid = row['class_id']
            if cid not in family:
                continue
            cls = sources.classes[cid]
            require(cid not in seen and (row['name'], row['defining_loader'], row['source_sha256'])
                    == (cls['name'], cls['origin']['loader'], cls['origin']['sha256']),
                    'Missing or inconsistent layout identity')
            seen.add(cid)
            if row['candidate'] is not None:
                eligible.add(cid)
            else:
                require(cls['access'] & 0x400, 'Concrete receiver has no available layout')
    require(seen == family and eligible, 'Complete original receiver layout inventory required')
    return sorted(eligible)


def select(sources, cls, declaration):
    """Walk class declarations only. The abstract host already declares the signature."""
    seen = set()
    while True:
        cid = cls['id']
        require(cid not in seen, 'Cyclic override chain')
        seen.add(cid)
        raw = sources.raw(cls)
        signature = declaration['name'], declaration['descriptor']
        matches = [m for m in raw.methods if (m['name'], m['descriptor']) == signature]
        if matches:
            member = C.source_member(sources, cls, *signature)
            require(member['access'] & 7 in (1, 4) and not member['access'] & 0x108,
                    'A public or protected virtual Java override is required')
            if member['access'] & 0x400:
                require(member['code_sha256'] is None, 'Abstract method cannot own Code')
                return None
            require(member['code_sha256'] and (member['method'] != declaration['method']
                    or (member == declaration and F.concrete_long(declaration))),
                    'Expected original override or inherited concrete long declaration')
            F.F.reference_loader_constraints(sources, sources.classes[declaration['class_id']], cls,
                                             [], signature[1][2:])
            return member
        require(cid != declaration['class_id'] and raw.parent, 'Missing original host declaration')
        cls = sources.lookup(cls['origin']['loader'], raw.parent)
        require(cls is not None, 'Unresolved receiver superclass')


def table(sources, declaration, receivers):
    require(receivers and receivers == sorted(set(receivers)), 'Ordered distinct receiver IDs required')
    uid = declaration['method']
    rows, targets = [], {}
    for cid in receivers:
        target = select(sources, sources.classes[cid], declaration)
        if target is None:
            rows.append(dict(receiver=cid, target=None, error=14))
        else:
            method = target['method']
            require(targets.setdefault(method, target) == target, 'Conflicting original override identity')
            rows.append(dict(receiver=cid, target=method, error=0))
    require(targets, 'No original implementation found')
    member = dict(declaration, uid=uid, interface=False)
    return dict(member=member, label=f'boom_handle_vtable_{uid}_0', rows=rows,
                array_target=None, array_error=13, invocation=f'boom_handle_invoke_{uid}_0',
                targets=[targets[key] for key in sorted(targets)])


def project(sources, plans, prefix, namespace):
    require(plans and len({p['binding_label'] for p in plans}) == len(plans),
            'Nonempty set of distinct factory sites required')
    host = sources.classes[plans[0]['host']['class_id']]
    for p in plans:
        require(p['host']['class_id'] == host['id'] and F.site(sources, host, p['constant']) == p,
                'Reconstruct each protected reference from the same original host')
    family = hierarchy(sources, host)
    generated = check_generated(prefix, namespace, family)
    receivers = layout_candidates(sources, family)
    declarations = {p['implementation_member']['method']: p['implementation_member'] for p in plans}
    tables = [table(sources, declarations[u], receivers) for u in sorted(declarations)]
    return dict(tables=tables, assembly=D.render(tables), original_family=sorted(family),
                layout_receivers=receivers, generated_types_checked=generated,
                receiver_pruning=False, original_Java_Code_changed=False, executed=False)
