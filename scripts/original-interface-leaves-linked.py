"""Check field and null returns reached through original interface tables in a new PE."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location('linked_leaves_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = _load('original-method-batch-linked')
GETTER = _load('original-int-getter-linked')
require = BATCH.require


def _receivers(plan, call, uid):
    table = plan['tables'][str(call['table'])]
    site = plan['sites'][call['label']]
    require(site['opcode'] == 185 and site['table'] == table['id'] == call['table']
            and call['caller'] in site['caller_methods'] and site['label'] == call['label']
            and site['dispatch']['interface'] and table['interface'], 'Changed interface site')
    rows = table['rows']
    require(len({r['receiver'] for r in rows}) == len(rows), 'Duplicate receiver')
    return {r['receiver'] for r in rows if r['target'] == uid and not r['error']}


def bind(request, binding, plan, linked):
    """Rebuild receiver intersections using the current image, allowing relocated callers."""
    require(request['verified'] and binding['verified'] and not request['dispatch_rows_pruned']
            and not any(x['execution_inferred'] for x in (request, binding, plan, linked)),
            'Expected original, unpruned dispatch')
    roots = request['original_method_roots']
    ids = [m['UID'] for m in roots]
    require(ids and len(ids) == len(set(ids)) and len({m['ClassID'] for m in roots}) == 1
            and ids == request['direct_method_ids'] and not request['calls'], 'Different leaf batch')
    first = BATCH.join([], linked['calls'], ids, binding, plan['tables'], ids[0])
    family = _receivers(plan, first, ids[0])
    require(roots[0]['ClassID'] in family, 'Missing declaring receiver')
    by_pc = {c['PC']: c for c in linked['calls'] if c['caller'] == first['caller']}
    result = []
    for peer in request['leaf_paths']:
        prior = peer['call']
        call = by_pc.get(prior['PC'])
        uid = peer['method']
        require(call and call['incoming'] and not call['outgoing'] and call['PC'] >= first['end_PC']
                and all(call[k] == prior[k] for k in ('caller', 'label', 'end_PC', 'table')),
                'Changed companion call')
        receivers = sorted(family & _receivers(plan, call, uid))
        require(roots[0]['ClassID'] in receivers and receivers == peer['receivers'],
                'Shared implementation or override changed')
        result.append(dict(UID=uid, call=call, receivers=receivers))
    require([r['UID'] for r in result] == ids[1:], 'Missing or repeated companion')
    return dict(retained_call=first, receivers=sorted(family), companions=result, execution_inferred=False)


def null_return(image, symbols, frames, method, assembly):
    """Follow aconst_null and areturn through the one-local Win64 return spill."""
    uid = method['UID']
    shape = GETTER.GETTER.shape(method['descriptor'])
    require(shape and shape.reference and not method['access'] & 0x528 and not method['original_handlers']
            and method['max_locals'] == method['max_stack'] == 1 and method['emitted_PCs'] == [0, 1]
            and bytes.fromhex(method['Code_hex']) == b'\x01\xb0'
            and method['Code_SHA256'] == sha256(b'\x01\xb0').hexdigest(), 'Expected a null reference leaf')
    start = symbols[f'boom_m{uid}_body']
    size = frames[start] - start
    require(start > 0 and size > 0 and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
            'Invalid null leaf frame')
    body = image.at(start, size)
    spans = BATCH.STEPS._trace(body, uid, [0, 1], assembly)
    _, lo, hi = spans[0]
    require(body[lo:hi] == bytes.fromhex('48c7c000000000 48898424c8000000'), 'Different null operand')
    marker = bytes.fromhex('c78424e800000001000000')
    load = bytes.fromhex('488b8424c8000000 eb0c')
    require(body[hi:hi+len(marker+load)] == marker + load, 'Different null return branch')
    error = hi + len(marker + load)
    tail = body[error:error+20]
    require(len(tail) == 20 and tail[:6] == bytes.fromhex('488b4c2430 e8')
            and start + error + 10 + struct.unpack_from('<i', tail, 6)[0] == symbols['boom_exception_materialize']
            and tail[10:] == bytes.fromhex('33c0 4889842400010000'), 'Different null return spill')
    return dict(UID=uid, return_RVA=start + hi + len(marker), spill_RVA=start + error + 12)


def verify(image, symbols, materialized, assembly, *, methods, selected, directory, fields, request, binding, plan):
    ids = [r['UID'] for r in methods]
    roots = {r['UID']: r for r in request['original_method_roots']}
    require(len(ids) == len(set(ids)) and set(ids) == roots.keys()
            and selected.keys() == {str(uid) for uid in ids} and fields.keys() <= selected.keys(),
            'Different selected methods')
    frames = {start: end for start, end, _ in materialized['runtime_functions']}
    require(len(frames) == len(materialized['runtime_functions']), 'Ambiguous method frame')
    rows = BATCH.DIRECTORY.verify(image, symbols, directory, ids, selected)
    paths = BATCH.PATHS.verify(image, symbols, plan, materialized)
    result = bind(request, binding, plan, paths)
    readers, nulls = [], []
    for method in methods:
        uid = method['UID']
        original = roots[uid]
        item = selected[str(uid)]
        require(original['ClassID'] == item['class_id'] == method['Class']
                and original['origin']['sha256'] == item['source_sha256'] == method['Class_SHA256']
                and original['Code_SHA256'] == item['code_sha256'] == method['Code_SHA256']
                == sha256(bytes.fromhex(method['Code_hex'])).hexdigest()
                and all(original[k] == method[k] for k in ('access', 'name', 'descriptor'))
                and all(item[k] == method[k] for k in ('name', 'descriptor')), 'Replayed method changed')
        require(BATCH.ENTRIES.instance_entry(image, symbols, uid, method['access'], frames) == 'jump',
                'Different instance entry')
        if str(uid) in fields:
            readers.append(GETTER.verify(image, symbols, materialized, method, assembly, fields[str(uid)]))
        else:
            nulls.append(null_return(image, symbols, frames, method, assembly))
    return dict(result, directory=rows, paths=paths, readers=readers, null_returns=nulls)
