"""Pack independently assembled original method pairs into a single MASM unit.

Only declarations change. Public entries and method bodies stay byte-for-byte
identical, including the class initialization wrappers on static methods.
"""
from hashlib import sha256
import re


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _declarations(header):
    imports, public = {}, []
    lines = [s for s in header.splitlines() if s and not s.startswith(';')]
    require(lines and lines[0] == 'option casemap:none', 'Expected case-sensitive MASM')
    for line in lines[1:]:
        if line.startswith('PUBLIC '):
            public.append(line[7:])
            continue
        match = re.fullmatch(r'EXTERN (boom_[a-zA-Z_0-9]+):(BYTE|PROC)', line)
        require(match and match[1] not in imports, 'Invalid external declaration')
        imports[match[1]] = match[2]
    return imports, public


def _method_pair(method, unit, read_assembly, procedure_spans):
    uid = method['UID']
    entry = f'boom_m{uid}'
    labels = [entry, entry + '_body']
    text = read_assembly(unit['assembly'])
    require(unit['complete_COFF_equal'] is True and sorted(unit['exports']) == labels
            and '\r' not in text and sha256(text.encode('ascii')).hexdigest()
            == method['assembly_SHA256'] == unit['assembly']['digest']['sha256'], 'Unqualified method code')
    header, marker, body = text.partition('.code\n')
    require(marker and body.endswith('\nEND\n'), 'Expected a complete MASM unit')
    body = body[:-4]
    imports, public = _declarations(header)
    require(public == labels and imports.keys() == set(unit['imports'])
            and imports.keys().isdisjoint(labels), 'Different method exports or imports')
    spans = procedure_spans(body)
    frame = ' FRAME' if method['access'] & 8 else ''
    require(list(spans) == labels and body.startswith(f'{entry} PROC{frame}\n')
            and body.startswith(entry + '_body PROC FRAME\n', spans[labels[1]][0])
            and not body[spans[labels[1]][1]:].strip(), 'Unexpected procedure boundaries')
    gap = body[spans[entry][1]:spans[labels[1]][0]]
    require(all(line.startswith(';') or not line for line in gap.splitlines()),
            'Unexpected data between procedures')
    hashes = {n: sha256(body[a:b].encode('ascii')).hexdigest() for n, (a, b) in spans.items()}
    return imports, hashes, body


def pack(methods, units, read_assembly, procedure_spans, *, check_method=None):
    """Resolve imports within the batch only when the exact public procedure exists."""
    objects = {u['UID']: u for u in units}
    require(objects and len(objects) == len(methods) == len(units)
            and objects.keys() == {m['UID'] for m in methods}
            and all(type(row['UID']) is int and 0 <= row['UID'] <= 0xffffffff
                    for group in (methods, units) for row in group), 'Expected one object per method')
    imports, blocks, hashes = {}, [], {}
    for method in sorted(methods, key=lambda item: item['UID']):
        unit = objects[method['UID']]
        declarations, procedures, body = _method_pair(method, unit, read_assembly, procedure_spans)
        if check_method is not None:
            check_method(method, declarations, body)
        for name, kind in declarations.items():
            require(imports.setdefault(name, kind) == kind, 'Conflicting external declarations')
        hashes.update(procedures)
        blocks.append(body)

    # All exports are known before processing forward references or cycles.
    local = sorted(imports.keys() & hashes.keys())
    for name in local:
        require(imports.pop(name) == 'PROC', 'Local method imported as data')
    result = ('option casemap:none\n' + ''.join(f'EXTERN {n}:{k}\n' for n, k in sorted(imports.items()))
              + ''.join('PUBLIC ' + n + '\n' for n in hashes) + '.code\n' + ''.join(blocks) + 'END\n')
    require({name: sha256(result[a:b].encode('ascii')).hexdigest()
             for name, (a, b) in procedure_spans(result).items()} == hashes, 'Packed procedure changed')
    return dict(assembly=result, imports=sorted(imports), exports=list(hashes),
                procedure_hashes=hashes, resolved_imports=local)
