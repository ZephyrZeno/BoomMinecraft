"""Bind public interface declarations to complete, existing receiver tables.

Each thunk forwards the original arguments to the normal assembly dispatch
service. No implementation is selected here. The caller must verify the input
tables against the original dispatch index and the current linked image.
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def index(value, limit):
    return type(value) is int and 0 <= value < limit


def validate_row(row, types, methods):
    uid, holder, slot, table, access = (row[k] for k in
        ('method_uid', 'holder', 'declared_slot', 'table_id', 'access'))
    require(index(uid, methods) and index(holder, types) and index(slot, 65536)
            and index(table, 1 << 32), 'Invalid declaration or dispatch table index')
    # Same modifier set as mhov_query_interface. Access checks run at resolution.
    require(index(access, 65536) and access & 1 and not access & ~0x1cc1,
            'Public abstract or default interface method required')


def directory_model(selection, classes, methods, *, type_capacity, method_capacity,
                    source_epoch, namespace_token, table_symbols):
    """Use all selected interface tables, even those with unavailable targets."""
    require(selection['dispatch_rows_pruned'] is False, 'Pruned dispatch is not admissible')
    rows, object_methods, seen = [], [], set()
    for key, table in selection['selected_dispatch_tables'].items():
        if table['interface'] is False:
            continue
        tid, uid = table['id'], table['resolved_method']
        require(table['interface'] is True and str(tid) == key and index(tid, 1 << 32)
                and index(uid, method_capacity) and uid not in seen and table['diagnostic'] is None,
                'Expected a unique, resolved interface table')
        seen.add(uid)
        symbol = f'boom_batch_vtable{tid}'
        require(symbol in table_symbols and symbol in selection['selected_dispatch_data_sha256'],
                'Selected and linked table required')
        m = methods[str(uid)]
        holder = m['class_id']
        cls = classes[str(holder)]
        sig, origin = m['symbol'], cls['origin']
        require(index(holder, type_capacity) and holder == cls['id'] and uid == m['id']
                and m['class_sha256'] == origin['sha256'] and origin['loader'] == sig['loader']
                and cls['name'] == sig['owner'] and sig['name'] not in ('<init>', '<clinit>')
                and sig['descriptor'].startswith('(') and cls['method_ids'].count(uid) == 1,
                'Original declaration, loader, Class hash or slot differs')
        # invokeinterface can resolve public Object methods. Their class
        # semantics and array targets must not become interface-relative slots.
        if not cls['access'] & 0x200:
            require(cls['name'] == 'java/lang/Object' and origin['loader'] == 'bootstrap'
                    and m['access'] & 9 == 1 and table['array_target'] == uid
                    and table['array_error'] == 0, 'Unexpected non-interface declaration')
            object_methods.append(uid)
            continue
        require(cls['access'] & 0x8610 == 0x600 and table['array_target'] is None
                and table['array_error'] == 13, 'Inconsistent interface holder or array fallback')
        last = -1
        for entry in table['rows']:
            receiver, target, error = entry['receiver'], entry['target'], entry['error']
            require(index(receiver, type_capacity) and last < receiver and index(error, 1 << 32)
                    and (target is None if error else index(target, method_capacity)),
                    'Invalid receiver order, target or error row')
            last = receiver
        row = dict(method_uid=uid, holder=holder, declared_slot=cls['method_ids'].index(uid),
                   table_id=tid, access=m['access'])
        validate_row(row, type_capacity, method_capacity)
        rows.append(row)
    rows.sort(key=lambda r: r['method_uid'])
    return dict(schema='MHID64/1', source_epoch=source_epoch, namespace_token=namespace_token,
                type_capacity=type_capacity, method_capacity=method_capacity,
                rows=rows, object_methods=sorted(object_methods))


def directory_assembly(model):
    """Emit an immutable UID index and receiver-checked tail calls (Windows x64)."""
    rows = model['rows']
    require(model['schema'] == 'MHID64/1' and rows, 'Expected a nonempty interface directory')
    types, methods = model['type_capacity'], model['method_capacity']
    epoch, token = model['source_epoch'], model['namespace_token']
    require(all(index(n, 1 << 32) and n for n in (types, methods))
            and all(index(n, 1 << 64) and n for n in (epoch, token)),
            'Invalid namespace, epoch or capacities')
    tables, names = set(), {'boom_mhn_method_pool', 'boom_mhn_virtual_pool'}
    previous = -1
    entries, code = [], []
    for row in rows:
        validate_row(row, types, methods)
        uid, holder, table = row['method_uid'], row['holder'], row['table_id']
        require(uid > previous and table not in tables and uid not in model['object_methods'],
                'Non-unique or unordered interface identity')
        previous = uid
        tables.add(table)
        names.update((f'boom_t{holder}', f'boom_batch_vtable{table}'))
        entry = f'boom_mhn_interface_dispatch_{uid}'
        entries.extend((f' DWORD {uid},0', f' QWORD OFFSET {entry}'))
        code.extend((
            'ALIGN 8',
            f'midi_constraints_{uid} QWORD OFFSET boom_t{holder},OFFSET boom_t{holder}',
            '.code', f'PUBLIC {entry}', f'{entry} PROC FRAME', ' .endprolog',
            f' lea r8,boom_batch_vtable{table}', f' lea r9,midi_constraints_{uid}',
            ' jmp boom_batch_virtual_invoke', f'{entry} ENDP', '.const'))
    return '\n'.join([
        'option casemap:none', 'EXTERN boom_batch_virtual_invoke:PROC',
        *(f'EXTERN {name}:BYTE' for name in sorted(names)),
        '.const', 'ALIGN 8', 'PUBLIC boom_mhn_interface_dispatch_directory',
        f'boom_mhn_interface_dispatch_directory DWORD 04449484Dh,1,64,{len(rows)}',
        ' QWORD OFFSET boom_mhn_method_pool,OFFSET boom_mhn_virtual_pool,OFFSET midi_rows',
        f' QWORD {epoch},{token}', f' DWORD {types},{methods}', 'midi_rows LABEL BYTE',
        *entries, *code, 'END', ''])
