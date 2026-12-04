"""Pure immutable static-Unsafe directory source projection.

The caller must independently establish original Field64 identity, exact writable
storage ownership and reference-cell membership in an existing registered span.
This module adds no Java storage, type ID, field ID or oop root.
"""
import re


def check(value, message):
    if not value:
        raise ValueError(message)


def project(rows, *, type_capacity, field_capacity, root_cells, source_sha256):
    check(all(type(x) is int and 0 < x <= 0xffffffff for x in (type_capacity, field_capacity, root_cells)),
          'Explicit positive namespace/root capacities required')
    check(field_capacity <= 0xffffff and type_capacity <= 0x100000 and root_cells <= 0xffffff,
          'Original UFL2/normal namespace capacity bound exceeded')
    check(re.fullmatch('[0-9a-f]{64}', source_sha256) is not None, 'Exact selected source SHA256 required')
    result = []
    previous = -1
    storage = set()
    for row in rows:
        ident, holder, slot = (row[key] for key in ('field_id', 'holder', 'field_index'))
        kind, width, ref = (row[key] for key in ('kind', 'width', 'reference'))
        check(type(ident) is type(holder) is type(slot) is int and previous < ident < field_capacity and
              0 <= holder < type_capacity and 0 <= slot <= 0xffffffff, 'Original static identities must be ordered/unique')
        check(1 <= kind <= 9 and width == (1,1,2,2,4,8,4,8,8)[kind-1] and type(ref) is bool and ref == (kind == 9),
              'Original static kind/width/reference differs')
        access = row['access']
        check(type(access) is int and 0 <= access <= 0xffff and access & 8 and
              row['original_Field64_flags'] == (2 | int(ref)) and row['original_Field64_address_function'] == 0,
              'An original unbound static Field64 is required')
        symbol = 'boom_s'+str(holder)+'_'+str(slot)
        check(row['storage_symbol'] == symbol and symbol not in storage, 'Actual static storage identity duplicated')
        storage.add(symbol)
        root_index = row['registered_root_index']
        check((type(root_index) is int and 0 <= root_index < root_cells) if ref else root_index is None,
              'Reference static must already be a registered root; scalar must have no oop root')
        result.append(dict(field_id=ident, holder=holder, field_index=slot, kind=kind, width=width,
            reference=ref, access=access, storage_symbol=symbol,
            root_index=root_index if ref else 0xffffffff,
            original_Field64_symbol='boom_java_unsafe_field_page'+str(ident//1024),
            original_Field64_offset=(ident%1024)*64))
        previous = ident
    check(result, 'One or more proven original static bindings required')
    return dict(schema='source_bound_UFST128_v1', type_capacity=type_capacity, field_capacity=field_capacity,
        root_cells=root_cells, source_sha256=source_sha256, rows=result,
        original_Field64_and_cookie_unchanged=True, new_storage_or_roots=False)


def extend_bindings(previous, additions, *, root_cells, source_sha256):
    """Reproject an unchanged namespace after a separately proved root append.

    Callers must prove actual storage/Field64 identity for each addition and
    the current root-bank extent. Existing bindings retain their exact root
    indices and field identities. This function only emits immutable metadata.
    """
    check(previous.get('schema') == 'source_bound_UFST128_v1', 'Previous UFST model required')
    old = []
    for row in previous['rows']:
        old.append(dict(field_id=row['field_id'], holder=row['holder'], field_index=row['field_index'],
            kind=row['kind'], width=row['width'], reference=row['reference'], access=row['access'],
            storage_symbol=row['storage_symbol'], registered_root_index=row['root_index'] if row['reference'] else None,
            original_Field64_flags=2 | int(row['reference']), original_Field64_address_function=0))
    canonical = project(old, type_capacity=previous['type_capacity'], field_capacity=previous['field_capacity'],
                        root_cells=previous['root_cells'], source_sha256=previous['source_sha256'])
    check(canonical == previous, 'Previous UFST facts are not canonical')
    check(type(root_cells) is int and root_cells >= previous['root_cells'], 'Existing registered roots cannot shrink')
    combined = sorted(old + list(additions), key=lambda row: row['field_id'])
    current = project(combined, type_capacity=previous['type_capacity'], field_capacity=previous['field_capacity'],
                      root_cells=root_cells, source_sha256=source_sha256)
    by_id = {row['field_id']: row for row in current['rows']}
    check(all(by_id[row['field_id']] == row for row in previous['rows']), 'An existing static binding changed')
    return current


def directory_assembly(model):
    check(model.get('schema') == 'source_bound_UFST128_v1', 'Explicit UFST source model required')
    rows = model['rows']
    imports = {'boom_java_unsafe_field_pool', 'boom_probe_static_roots', 'boom_probe_static_root_count',
               'boom_java_class_pool', 'boom_runtime_type_map', 'boom_heap_ptr'}
    imports |= {row['storage_symbol'] for row in rows}
    imports |= {row['original_Field64_symbol'] for row in rows}
    digest = bytes.fromhex(model['source_sha256'])
    words = [int.from_bytes(digest[n:n+8], 'little') for n in range(0, 32, 8)]
    text = 'option casemap:none\n' + ''.join('EXTERN '+name+':BYTE\n' for name in sorted(imports))
    text += '.const\nALIGN 8\nPUBLIC boom_unsafe_static_pool\nPUBLIC boom_unsafe_static_rows\n'
    text += 'boom_unsafe_static_pool DWORD 054534655h,1,128,'+str(model['field_capacity'])+'\n'
    text += ' QWORD OFFSET boom_java_unsafe_field_pool,OFFSET boom_unsafe_static_rows\n'
    text += ' QWORD OFFSET boom_probe_static_roots,OFFSET boom_probe_static_root_count\n'
    text += ' QWORD OFFSET boom_java_class_pool,OFFSET boom_runtime_type_map,OFFSET boom_heap_ptr\n'
    text += ' DWORD '+','.join(map(str, [len(rows), 48, model['type_capacity'], model['root_cells'], 0, 0]))+'\n'
    text += ' QWORD '+','.join('0'+format(word, 'x')+'h' for word in words)+'\n'
    text += 'boom_unsafe_static_rows LABEL BYTE\n'
    for row in rows:
        text += ' DWORD '+','.join(map(str, [row['field_id'], row['holder'], row['field_index'], row['kind'], row['width'], int(row['reference'])]))+'\n'
        text += ' QWORD OFFSET '+row['storage_symbol']+'\n'
        text += ' DWORD '+str(row['root_index'])+','+str(row['access'])+'\n'
        text += ' QWORD OFFSET '+row['original_Field64_symbol']+'+'+str(row['original_Field64_offset'])+'\n'
    return text+'END\n'


def service_assembly(kernel):
    check(isinstance(kernel, str) and kernel.startswith('.const\n') and '\r' not in kernel and
          not re.search(r'^\s*END\s*$', kernel, re.M | re.I), 'Complete LF static kernel fragment required')
    procs = {'boom_java_unsafe_memory', 'boom_heap_contains', 'boom_object_check',
             'boom_runtime_row', 'boom_java_class_typeid'}
    data = {'boom_unsafe_static_pool', 'boom_unsafe_static_rows', 'boom_java_unsafe_field_pool'}
    return 'option casemap:none\n'+''.join('EXTERN '+name+':PROC\n' for name in sorted(procs)) + \
        ''.join('EXTERN '+name+':BYTE\n' for name in sorted(data)) + kernel+'\nEND\n'


def route_typed_memory(assembly_text, *, original_service='boom_java_unsafe_memory',
                      static_service='boom_unsafe_static_memory_external'):
    """Retarget only verified native memory tail calls, preserving every byte else.

    The caller independently establishes the original native declarations,
    source/Frame identity and actual linked owner. This is a source transform,
    not native registration or proof of an arbitrary wrapper's ABI.
    """
    symbol = r'[A-Za-z_][A-Za-z_0-9]*'
    check(isinstance(original_service, str) and isinstance(static_service, str) and
          re.fullmatch(symbol, original_service) and re.fullmatch(symbol, static_service) and
          original_service != static_service, 'Distinct explicit assembler service names required')
    check(isinstance(assembly_text, str) and '\r' not in assembly_text and assembly_text.endswith('\n'),
          'Complete LF native assembly source required')
    old_token = r'\b' + re.escape(original_service) + r'\b'
    new_token = r'\b' + re.escape(static_service) + r'\b'
    check(not re.search(new_token, assembly_text), 'New service must not already be present')
    declarations = re.findall(r'^[ \t]*EXTERN ' + re.escape(original_service) + r':PROC[ \t]*$', assembly_text, re.M)
    tails = re.findall(r'^[ \t]*[jJ][mM][pP][ \t]+' + re.escape(original_service) + r'[ \t]*$', assembly_text, re.M)
    references = re.findall(old_token, assembly_text)
    check(len(declarations) == 1 and tails and len(references) == 1 + len(tails),
          'One original PROC import and exclusively native tail-JMP references required')
    routed = re.sub(old_token, static_service, assembly_text)
    check(re.sub(new_token, original_service, routed) == assembly_text, 'Complete native façade source inverse failed')
    return routed
