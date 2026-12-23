"""Batch original no-argument reference bridges with closed virtual dispatch.

The index and raw Class reader belong to the same verified class path as the
current selection. Discovery never creates a receiver or a method identity.
After compiler replay, pack the already qualified MASM into one code unit.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re


def _packer():
    path = Path(__file__).with_name('original-method-pack.py')
    spec = importlib.util.spec_from_file_location('original_method_pack', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PACK = _packer()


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


def _bridge(m, declarations, body):
    uid = m['UID']
    require(m['access'] == 0x1041 and m['emitted_PCs'] == [0, 1, 4]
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
    require(declarations.get(call) == 'PROC' and body.count(f'    call {call}\n') == 1,
            'Unexpected bridge call')


def pack(methods, units, read_assembly, procedure_spans):
    """Keep bridge-specific checks on top of the shared method packer."""
    result = PACK.pack(methods, units, read_assembly, procedure_spans, check_method=_bridge)
    require(not result.pop('resolved_imports'), 'Bridge imports a local export')
    return result
