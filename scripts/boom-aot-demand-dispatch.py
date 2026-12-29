"""Bind the complete virtual and interface MethodHandle directories after receiver expansion."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace


spec = spec_from_file_location('dispatch_directory', Path(__file__).with_name('boom-aot-method-dispatch.py'))
D = module_from_spec(spec)
spec.loader.exec_module(D)
B, R, SYMBOLS = D.B, D.R, D.SYMBOLS
read, checked, require = D.read, D.checked, D.require


def selection_for(selection, additions, providers):
    tables = selection['selected_dispatch_tables']
    data = selection['selected_dispatch_data_sha256']
    extra = additions.get('selected_dispatch_tables', {})
    names = additions.get('selected_dispatch_data_sha256', {})
    expected = {D.VTABLE + k for k in extra}
    require(tables.keys().isdisjoint(extra) and data.keys().isdisjoint(names)
            and {k for k in names if k.startswith(D.VTABLE)} == expected
            and {k for k in providers if k.startswith(D.VTABLE)} == expected
            and not selection['dispatch_rows_pruned'], 'Duplicate or unowned method dispatch tables')
    return dict(selected_dispatch_tables={**tables, **extra}, selected_dispatch_data_sha256={**data, **names},
                dispatch_rows_pruned=False)


def table_owner(ctx, dispatch, extra):
    tables = [u for u in dispatch['units'] if u['role'] == 'tables']
    if not extra:
        require(not tables, 'Unexpected new table owner')
        return
    unit, = tables
    R.INC.check_pair(unit, ctx.assembler)
    names = {D.VTABLE + key for key in extra}
    require(names == set(unit['exports']) == B.COFF.link_symbols(checked(unit['object']))[0]
            and ctx.previous['objects'].count(unit['object']) == 1
            and all(ctx.proposal['symbol_owners'][k] == unit['object'] for k in names),
            'Detached dispatch table producer')


def installed(ctx):
    ref, prior, links, decl = D.baseline(ctx.active)
    models, added, selection, virtual, original = D.history(ctx.active, prior, links, decl)
    previous = ctx.extension['details']['method-dispatch']
    receipt = read(previous)
    require(receipt['previous'] == ref and receipt['selection'] == ctx.active.record['selection'],
            'Different installed dispatch selection')
    for kind, role in D.ROLES.items():
        unit = ctx.owner(role)
        data = D.A.assembly(kind, models[kind]).encode('ascii')
        require(unit['previous'] == ctx.active.owner(role)['object']
                and sha256(data).hexdigest() == unit['projected_sha256']
                and receipt['results']['added_symbols'][role] == D.delta(kind, prior[kind], models[kind])
                and receipt['results'][kind] == dict(rows=len(models[kind]['rows']),
                                                     added=[r['method_uid'] for r in added[kind]]),
                'Different installed dispatch directory')
    return previous, models, selection, virtual, original, links['classes'].keys()


def disposition(extra, added, models, virtual):
    """Record normal Java calls that have no MethodHandle entry, without pruning their receiver tables."""
    selected = {str(r['table_id']): (k, r['method_uid']) for k, rows in added.items() for r in rows}
    require(len(selected) == sum(map(len, added.values())) and selected.keys() <= extra.keys(),
            'Unexpected MethodHandle table')
    ordinary = []
    for key in sorted(extra, key=int):
        row = extra[key]
        uid = row['resolved_method']
        if key in selected:
            require(selected[key] == ('interface' if row['interface'] else 'virtual', uid),
                    'MethodHandle declaration differs')
            continue
        facts = virtual['rows'][uid]
        if row['interface']:
            require(uid in models['interface']['object_methods'], 'Missing interface MethodHandle')
        else:
            require(facts[5] != 1 or facts[3] & 0x0f0f0000 != 0x05010000 or facts[3] & 0x100000,
                    'Missing virtual MethodHandle')
        ordinary.append(dict(table_id=row['id'], method_uid=uid, interface=row['interface'], identity=facts))
    return ordinary


def project(ctx):
    previous, installed_models, selection, virtual, original, classes = installed(ctx)
    dispatch = read(ctx.factory['dispatch'])
    require(dispatch['selection'] == ctx.active.record['selection']
            and dispatch['namespace'] == ctx.active.record['namespace']
            and dispatch['status'] == 'dispatch_paired' and not dispatch['receiver_pruning']
            and not any(dispatch[k] for k in B.FLAGS), 'Different dispatch batch')
    additions = dispatch['plan']['additions']
    extended = selection_for(selection, additions, ctx.proposal['symbol_owners'])
    extra = additions.get('selected_dispatch_tables', {})
    table_owner(ctx, dispatch, extra)
    if extra:
        inventory = read(ctx.feedback['inventory'])
        index = B.local(read(inventory['batch'])['dispatch']['index'], B.PAIR.ROOT)
        D.qualify(index, extra)
        additions = D.declarations(read(ctx.old['base_prefix'])['base'], extra)
        for key, rows in additions.items():
            for name, row in rows.items():
                require(original[key].setdefault(name, row) == row, 'Different method declaration or Class')
    virtual = D.extend_virtual(virtual, ctx.members, ctx.new)
    models, added = D.A.project(extended, original, virtual, ctx.new, installed_models,
                                 table_ids=extended['selected_dispatch_tables'].keys(), class_symbols=classes)
    ordinary = disposition(extra, added, models, virtual)
    return SimpleNamespace(previous=previous, prior=installed_models, models=models, added=added, ordinary=ordinary,
                           selection=extended, declarations=original, virtual=virtual, classes=classes, extra=extra)


def assemble(ctx):
    state = project(ctx)
    previous, installed_models, models = state.previous, state.prior, state.models
    added, ordinary, extra = state.added, state.ordinary, state.extra
    changes, counts = {}, {}
    for kind, role in D.ROLES.items():
        rows = added[kind]
        changes[role] = D.delta(kind, installed_models[kind], models[kind])
        output = D.A.assembly(kind, models[kind]).encode('ascii')
        ctx.pair(role, output, SYMBOLS[role], **changes[role])
        require(B.COFF.link_symbols(checked(ctx.owner(role)['object'])) == D.symbols(kind, installed_models[kind])
                and B.COFF.link_symbols(checked(ctx.units[role]['object'])) == D.symbols(kind, models[kind]),
                'Different method dispatch symbols')
        D.physical(ctx.object(role), kind, models[kind])
        counts[kind] = dict(rows=len(models[kind]['rows']), added=[r['method_uid'] for r in rows])
    return dict(previous=previous, verified=True, dispatch=ctx.factory['dispatch'], added_tables=len(extra),
                results=dict(added_symbols=changes, ordinary_tables=ordinary, **counts), **B.FLAGS)
