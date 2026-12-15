"""Bind a JNA Structure or Union constructor and its inherited read() to the final PE."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('structure_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CTOR = load('original-simple-constructor-linked')
PATH = load('original-call-path-linked')
require = CTOR.require
CLASSFILE = load('verify-translation-ir')
STRUCTURE = 'com/sun/jna/Structure'
UNION = 'com/sun/jna/Union'
SIGNATURE = '(Lcom/sun/jna/Pointer;)V'


def one(rows, uid):
    matches = [row for row in rows if row['UID'] == uid]
    require(len(matches) == 1, 'Expected exactly one constructor in the batch')
    return matches[0]


def shape(root, method, calls):
    """Check original operands, including both constant pool indices, before linking."""
    uid, owner = root['UID'], root['Class']
    require(method['UID'] == uid and root['ClassID'] == method['Class']
            and root['origin']['sha256'] == method['Class_SHA256'] and not root['already_selected_Code']
            and root['name'] == method['name'] == '<init>' and root['descriptor'] == method['descriptor'] == SIGNATURE
            and not method['access'] & 0x528 and not method['original_handlers']
            and method['emitted_PCs'] == [0, 1, 2, 5, 6, 9] and len(calls) == 2,
            'Expected the original instance constructor taking one Pointer')
    parent, read = calls
    superclass = parent['member']['owner']
    require(superclass in (STRUCTURE, UNION) and superclass != owner
            and parent['caller'] == read['caller'] == uid and (parent['PC'], read['PC']) == (2, 6)
            and (parent['opcode'], read['opcode']) == (183, 182)
            and parent['kind'] == 'selected' and read['kind'] == 'inherited-or-special-resolution'
            and parent['member'] == dict(owner=superclass, name='<init>', descriptor=SIGNATURE, interface=False)
            and read['member'] == dict(owner=owner, name='read', descriptor='()V', interface=False),
            'Expected the JNA superclass constructor followed by invokevirtual read()')
    a, b = parent['constant'], read['constant']
    require(0 < a <= 65535 and 0 < b <= 65535 and a != b, 'Invalid constant pool references')
    code = b'\x2a\x2b\xb7' + a.to_bytes(2, 'big') + b'\x2a\xb6' + b.to_bytes(2, 'big') + b'\xb1'
    require(bytes.fromhex(method['Code_hex']) == code and root['Code_length'] == len(code)
            and sha256(code).hexdigest() == method['Code_SHA256'] == root['Code_SHA256'],
            'Changed Pointer forwarding or read bytecode')


def union_hierarchy(class_files, selected, root, calls, dest):
    """Use original class bytes to prove Child -> Union -> Structure and resolve both operands."""
    parent, read = calls
    entries = [selected[str(uid)] for uid in (root['UID'], parent['target'], dest)]
    ids = [entry['class_id'] for entry in entries]
    require(isinstance(class_files, dict) and len(set(ids)) == 3 and set(ids) <= class_files.keys(),
            'Expected the original child, Union and Structure class files')
    files = []
    for cid, name, entry in zip(ids, (root['Class'], UNION, STRUCTURE), entries):
        data = class_files[cid]
        require(sha256(data).hexdigest() == entry['source_sha256'], 'Changed original JNA class')
        source = CLASSFILE.Source(data)
        require(source.name == name and not source.access & 0x200, 'Different JNA class or interface')
        matches = [m for m in source.methods
                   if (m['name'], m['descriptor']) == (entry['name'], entry['descriptor'])]
        require(len(matches) == 1 and not matches[0]['access'] & 0x50a, 'Expected an instance method with Code')
        body = source.code(matches[0])
        require(body and sha256(body['bytes']).hexdigest() == entry['code_sha256'], 'Different JNA method Code')
        files.append(source)
    child, union, structure = files
    require(child.parent == union.name and union.parent == structure.name, 'Different JNA superclass chain')
    require(not any((m['name'], m['descriptor']) == ('read', '()V')
                    for source in (child, union) for m in source.methods), 'Shadowed Structure.read()')
    for call in (parent, read):
        cp = call['constant']
        require(cp < len(child.cp) and child.cp[cp] and child.cp[cp][0] == 10
                and child.member(cp) == call['member'], 'Changed constructor or read() method reference')


def plan(request, replay, previous, selection, directory, update, dispatch, *, class_files=None):
    """Keep all receivers from the retained table even when only one method is admitted."""
    require(request['verified'] and replay['verified'] and dispatch['verified']
            and not replay['failed_methods'] and not request['deferred_UIDs']
            and len(request['direct_method_ids']) == 1, 'Expected one direct constructor root')
    uid = request['direct_method_ids'][0]
    root = one(request['original_method_roots'], uid)
    method = one(replay['original_methods'], uid)
    calls = [row for row in request['calls'] if row['caller'] == uid]
    shape(root, method, calls)
    parent, read = calls
    target, cid = parent['target'], method['Class']
    selected = selection['selected_methods']
    require(str(uid) not in previous['selected_methods'] and update['covered_UIDs'] == [uid]
            and selected[str(uid)] == dict(class_id=cid, name='<init>', descriptor=SIGNATURE,
                source_sha256=method['Class_SHA256'], code_sha256=method['Code_SHA256']),
            'Expected a newly selected constructor')
    family = CTOR.FAMILY.plan(directory, update, selected, [uid])
    require(family == update['linked'], 'Changed reflection directory')
    projection = dispatch['projection']
    require(projection['verified'] and not projection['receiver_pruning']
            and len(projection['retained_tables']) == len(dispatch['qualified']) == 1,
            'Expected one complete retained table')
    site = dispatch['qualified'][0]
    label = f"boom_batch_call_{cid}_{read['constant']}_182"
    require((site['caller'], site['PC'], site['end_PC'], site['label']) == (uid, 6, 9, label)
            and site['inherited']['selected'] and label not in previous['selected_dispatch_sites'],
            'Missing new inherited read call')
    table = str(site['table'])
    retained = projection['retained_tables'][0]
    require(retained['original_table'] == previous['selected_dispatch_tables'][table]
            == selection['selected_dispatch_tables'][table], 'Changed original receiver table')
    incoming = dict(sites={}, tables={}, selected_calls=[], unselected_calls=[], execution_inferred=False)
    path = PATH.project(selection, incoming, [site], retained_tables=[retained])
    inherited = site['inherited']
    dest = inherited['method']
    hits = [r for r in path['tables'][table]['rows'] if r['receiver'] == cid]
    require(len(hits) == 1 and not hits[0]['error'] and hits[0]['target'] == dest
            and path['tables'][table]['resolved_method'] == dest
            and inherited['owner'] != cid and parent['defining_class'] != cid,
            'Constructor receiver must resolve to the inherited Structure.read()')
    for ident, owner, name, descriptor in ((target, parent['defining_class'], '<init>', SIGNATURE),
                                           (dest, inherited['owner'], 'read', '()V')):
        entry = selected[str(ident)]
        require(entry == previous['selected_methods'][str(ident)] and entry['class_id'] == owner
                and entry['name'] == name and entry['descriptor'] == descriptor, 'Different JNA member')
    require(selected[str(dest)]['code_sha256'] == inherited['Code_SHA256'], 'Different inherited read() Code')
    if parent['member']['owner'] == UNION:
        union_hierarchy(class_files, selected, root, calls, dest)
    else:
        require(inherited['owner'] == parent['defining_class']
                and selected[str(dest)]['source_sha256'] == selected[str(target)]['source_sha256'],
                'Structure methods differ from their original source')
    symbols = set(family['symbols']) | set(path['symbols']) | {CTOR.PENDING}
    for ident in (target, dest):
        symbols.update((f'boom_m{ident}', f'boom_m{ident}_body'))
    return dict(uid=uid, target=target, family=family, path=path, inherited=dest, symbols=sorted(symbols),
                call=dict(caller=uid, PC=2, end_PC=5, label=f'boom_m{target}'))


def verify(image, symbols, materialization, model):
    """Check reflection metadata, both calls, receiver table and actual method entries."""
    ctor = CTOR.verify(image, symbols, materialization, model)
    route = PATH.verify(image, symbols, model['path'], materialization)
    frames = {start for start, end, _ in image.frames if end > start}
    dest = model['inherited']
    require(CTOR.FAMILY.ENTRIES.instance_entry(image, symbols, dest, 0, frames) == 'jump',
            'Expected a direct read() entry')
    return dict(verified=True, uid=model['uid'], constructor=ctor, read=route,
                inherited=dest, executed=False)
