"""Batch original no-argument reference bridges with closed virtual dispatch.

The index and raw Class reader belong to the same verified class path as the
current selection. Discovery never creates a receiver or a method identity.
After compiler replay, pack the already qualified MASM into one code unit.
"""
from hashlib import sha256
import re


def require(ok, message):
    if not ok:
        raise ValueError(message)


def _targets(table):
    targets = set()
    previous = -1
    for row in table['rows']:
        receiver = row['receiver']
        require(type(receiver) is int and previous < receiver, 'Unordered receiver rows')
        previous = receiver
    array = dict(target=table['array_target'], error=table['array_error'])
    for row in [*table['rows'], array]:
        uid, error = row['target'], row['error']
        require(type(error) is int and ((uid is None and error > 0) or
                (type(uid) is int and uid >= 0 and error == 0)), 'Ambiguous receiver result')
        if uid is not None:
            targets.add(uid)
    return targets


def _call(raw, method):
    if method['access'] != 0x1041 or not method['descriptor'].startswith(('()L', '()[')):
        return None
    code = raw.code(method)
    if not code or code['handlers'] or code['max_stack'] != 1 or code['max_locals'] != 1:
        return None
    body = code['bytes']
    if len(body) != 5 or body[:2] != b'\x2a\xb6' or body[-1] != 0xb0:
        return None
    cp = int.from_bytes(body[2:4], 'big')
    member = raw.member(cp)
    if (member['name'] != method['name'] or member['interface']
            or not member['descriptor'].startswith(('()L', '()['))
            or member['descriptor'] == method['descriptor']):
        return None
    return cp, member, sha256(body).hexdigest()


def discover(classes, selection, index, raw_class):
    """Find pending bridge methods without adding class states or pruning tables."""
    require(selection['dispatch_rows_pruned'] is False, 'Complete receiver tables required')
    pending = {int(name[6:]) for name in selection['unprovided_diagnostic_symbols']
               if re.fullmatch(r'boom_m[0-9]+', name)}
    installed = {row['class_id'] for row in selection['selected_classes']}
    selected = selection['selected_methods']
    sites = selection['selected_dispatch_sites']
    tables = selection['selected_dispatch_tables']
    requests, seen, calls, unresolved = [], set(), {}, {}
    for cls in classes:
        cid, ids = cls['id'], cls['method_ids']
        if cid not in installed or not pending.intersection(ids):
            continue
        raw = raw_class(cls)
        require(raw.name == cls['name'] and len(raw.methods) == len(ids), 'Class or slot list differs')
        for uid, method in zip(ids, raw.methods):
            if uid not in pending:
                continue
            require(uid not in seen and str(uid) not in selected, 'Ambiguous pending method')
            seen.add(uid)
            result = _call(raw, method)
            if result is None:
                continue
            cp, member, digest = result
            name = f'boom_batch_call_{cid}_{cp}_182'
            if name not in calls:
                try:
                    site = index.site(name)
                except ValueError as exc:
                    if not str(exc).startswith(('Source virtual site is absent:', 'Source virtual site is unavailable:')):
                        raise
                    unresolved[uid] = 'unindexed'
                    continue
                key = str(site['table'])
                table = index.table(site['table'])
                require(table['id'] == site['table'] and table['diagnostic'] is None
                        and tables.get(key, table) == table and sites.get(name, site) == site
                        and (name not in sites or key in tables), 'Different installed dispatch data')
                calls[name] = site, _targets(table)
            site, targets = calls[name]
            require(site['label'] == name and site['caller_class'] == cid and site['constant'] == cp
                    and site['opcode'] == 182 and site['diagnostic'] is None
                    and site['class_sha256'] == cls['origin']['sha256']
                    and site['descriptor'] == member['descriptor'], 'Different virtual invocation')
            if uid not in site['caller_methods']:
                unresolved[uid] = 'unindexed'
            elif any(str(target) not in selected for target in targets):
                unresolved[uid] = 'pending_receiver'
            else:
                requests.append(dict(class_id=cid, method_id=uid, name=method['name'],
                                     descriptor=method['descriptor'], code_sha256=digest,
                                     class_sha256=site['class_sha256']))
    return dict(requests=requests, unresolved=unresolved, linked=False, executed=False)


def pack(methods, units, read_assembly, procedure_spans):
    """Preserve each compiler procedure verbatim and share external declarations."""
    objects = {u['UID']: u for u in units}
    require(objects and len(objects) == len(methods) == len(units)
            and objects.keys() == {m['UID'] for m in methods}, 'Expected one object per method')
    imports, public, blocks, hashes = {}, [], [], {}
    for m in sorted(methods, key=lambda item: item['UID']):
        uid = m['UID']
        unit = objects[uid]
        entry = f'boom_m{uid}'
        labels = [entry, entry + '_body']
        require(type(uid) is int and uid >= 0 and m['access'] == 0x1041 and m['emitted_PCs'] == [0, 1, 4]
                and not m['original_handlers'] and m['max_locals'] == m['max_stack'] == 1
                and re.fullmatch('2ab6[0-9a-f]{4}b0', m['Code_hex'])
                and sha256(bytes.fromhex(m['Code_hex'])).hexdigest() == m['Code_SHA256'],
                'Expected an exact reference bridge replay')
        cp = int(m['Code_hex'][4:8], 16)
        call = f"boom_batch_call_{m['Class']}_{cp}_182"
        require(len(m['bindings']) == 1, 'Expected one bridge call')
        binding = m['bindings'][0]
        require(binding['label'] == call and binding['kind'] == 'virtual_dispatch'
                and binding['caller_method'] == uid and binding['caller_class'] == m['Class']
                and binding['opcode'] == 182 and binding['constant'] == cp and cp > 0,
                'Different call binding')
        text = read_assembly(unit['assembly'])
        require(unit['complete_COFF_equal'] is True and sorted(unit['exports']) == labels
                and '\r' not in text and sha256(text.encode('ascii')).hexdigest()
                == m['assembly_SHA256'] == unit['assembly']['digest']['sha256'], 'Unqualified bridge code')
        header, marker, body = text.partition('.code\n')
        require(marker and body.endswith('\nEND\n'), 'Expected a complete MASM unit')
        body = body[:-4]
        declarations, exports = {}, []
        for line in header.splitlines():
            if line == 'option casemap:none' or line.startswith(';') or not line:
                continue
            if line.startswith('PUBLIC '):
                exports.append(line[7:])
                continue
            match = re.fullmatch(r'EXTERN (boom_\w+):(BYTE|PROC)', line)
            require(match and match[1] not in declarations, 'Invalid external declaration')
            name, kind = match.groups()
            require(imports.setdefault(name, kind) == kind, 'Conflicting external declarations')
            declarations[name] = kind
        require(exports == labels and declarations.keys() == set(unit['imports'])
                and declarations.get(call) == 'PROC' and body.count(f'    call {call}\n') == 1,
                'Unexpected bridge exports, imports or call')
        spans = procedure_spans(body)
        require(list(spans) == labels and body.startswith(entry + ' PROC\n')
                and body[spans[labels[-1]][1]:].strip() == '', 'Unexpected procedure boundaries')
        gap = body[spans[entry][1]:spans[labels[-1]][0]]
        require(all(line.startswith(';') or not line for line in gap.splitlines()),
                'Unexpected data between procedures')
        for name, (start, end) in spans.items():
            hashes[name] = sha256(body[start:end].encode('ascii')).hexdigest()
        blocks.append(body)
        public.extend(labels)
    require(not set(public).intersection(imports), 'Bridge imports a local export')
    result = ('option casemap:none\n' + ''.join(f'EXTERN {n}:{k}\n' for n, k in sorted(imports.items()))
              + ''.join('PUBLIC ' + n + '\n' for n in public) + '.code\n' + ''.join(blocks) + 'END\n')
    require({name: sha256(result[a:b].encode('ascii')).hexdigest()
             for name, (a, b) in procedure_spans(result).items()} == hashes, 'Packed procedure changed')
    return dict(assembly=result, imports=sorted(imports), exports=public, procedure_hashes=hashes)
