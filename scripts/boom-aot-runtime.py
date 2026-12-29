"""BoomAOT's build-time adapter for original Java Code and the x64 assembly runtime.

Operate on an immutable parent and new files below .boom. Every replacement
requires a matching physical owner. No host code runs in the candidate.
"""
from collections import defaultdict
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import zipfile


spec = spec_from_file_location('boom_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
require, read, write, artifact, checked = B.require, B.read, B.write, B.artifact, B.checked
GUARDS = B._load('guarded-link-inputs')
PATCH = B._load('original-selection-patch')
READY = B._load('original-method-readiness-source')
MEMBERS = B._load('member-assembly-inputs')
TRACE = B._load('assembly-symbol-inventory-source')
FRAMES = B._load('verify-batch-frames')
STE = B._load('original-stack-trace-delta-source')
CTOR, ORDINARY = B.BANKS.CTOR_BANK, B.BANKS.ORDINARY_BANK
DIRECTORY = 'mhn-call-target-directory'
ROM = 'StackTraceElement-original-frame-ROM'
TRACES = 'contiguous-frames'


def find_owners(record, image):
    """Follow verified predecessors for retained objects. Ignore replaced ancestors."""
    roles = {CTOR, ORDINARY, DIRECTORY, ROM, TRACES}
    banks = B.BANKS.linked_banks(record['image'], read(record['pe']), read=read)
    physical = {o['path']: o for o in image['objects']}
    current, seen, owners = record['image'], set(), {}
    while roles:
        require(current and current['path'] not in seen, 'Missing or cyclic runtime ownership chain')
        seen.add(current['path'])
        parent = read(current)
        require(parent['verified'], 'Unverified runtime ancestor')
        for unit in parent['changed_units']:
            role, obj = unit['role'], unit['object']
            if role not in roles or physical.get(obj['path']) != obj:
                continue
            require(unit['complete_COFF_equal'] and parent['objects'].count(obj) == 1,
                    'Expected a verified physical runtime component')
            if role in (CTOR, ORDINARY):
                require(banks.get(obj['path']) == role, 'Different PE diagnostic owner')
            checked(obj)
            owners[role] = (unit, current)
            roles.remove(role)
        current = parent.get('parent')
    return owners


def original_text(unit):
    data = checked(unit['assembly']).read_bytes()
    require(sha256(data).hexdigest() == unit['projected_sha256'], 'Different physical assembly source')
    return data.decode('ascii')


def retire_bank(role, before, exports, model=None):
    """Perform both a forward and an inverse replay of exactly the supplied stops."""
    if role == CTOR:
        after, proof = B.BANKS.CTOR.retire(before, model, sorted(exports))
        kept = [row for row in model['rows'] if row['symbol'] not in exports]
    else:
        require(role == ORDINARY, 'Unknown runtime diagnostic role')
        after, proof = B.BANKS.ORDINARY.retire(before, sorted(exports), factories=set(), allowed_missing=set())
        kept = None
    check = B.BANKS.qualify(role, before, after, proof, exports, parent_model=model, remaining_rows=kept)
    require(set(check['removed']) == exports, 'Unaccounted diagnostic removal')
    return after, check


def confirm_retirement(role, names, methods, model):
    """The ordinary bank also contains preexisting generic stops for constructors."""
    rows = {row['symbol']: row for row in model['rows']} if model else {}
    for name in names:
        match = B.METHOD.fullmatch(name)
        require(match and int(match[1]) in methods, 'Expected an original Code entry')
        method = methods[int(match[1])]
        if method['name'] == '<init>':
            require(not method['access'] & 8 and method['descriptor'].endswith(')V'), 'Invalid constructor')
        if role == CTOR:
            require(name in rows and method['name'] == '<init>', 'Expected pending constructor')
            row = rows[name]
            require((row['Class'], row['slot'], row['descriptor'], row['original_Class_SHA256'],
                     row['original_Code_SHA256']) == (method['Class'], method['declared_slot'],
                     method['descriptor'], method['Class_SHA256'], method['Code_SHA256']),
                    'Different pending constructor identity')
        else:
            require(role == ORDINARY and not model, 'Unexpected diagnostic model')


def selection_patch(record, methods, procedures, retired, classes, *, previous=None):
    if previous is None:
        previous = read(record['selection'])
    updates = {}
    roots = []
    for uid, method in sorted(methods.items()):
        cid = method['Class']
        cls = classes[cid]
        require(cls['id'] == cid and cls['method_ids'][method['declared_slot']] == uid,
                'Method not owned by original class')
        updates[str(uid)] = dict(class_id=cid, name=method['name'], descriptor=method['descriptor'],
                                 source_sha256=method['Class_SHA256'], code_sha256=method['Code_SHA256'])
        roots.append(dict(loader=cls['origin']['loader'], owner=cls['name'], name=method['name'],
                          descriptor=method['descriptor'], method=uid, symbol=f'boom_m{uid}'))
    require(updates.keys().isdisjoint(previous['selected_methods'])
            and procedures.keys().isdisjoint(previous['selected_function_sha256']),
            'Attempted to overwrite an existing method')
    functions = {name: sha256(text.encode('ascii')).hexdigest() for name, text in procedures.items()}
    selection = dict(previous, selected_methods={**previous['selected_methods'], **updates},
                     selected_function_sha256={**previous['selected_function_sha256'], **functions},
                     requested_method_roots=previous['requested_method_roots'] + roots,
                     exports=previous['exports'] + [row['symbol'] for row in roots],
                     unprovided_diagnostic_symbols=sorted(set(previous[PATCH.DIAGNOSTICS]) - retired))
    patch = PATCH.create(record['selection'], selection, read=lambda ref: previous)
    require(PATCH.restore(patch, read=lambda ref: previous) == selection, 'Incomplete selection replay')
    return patch, selection


def confirm_pack(meta, folder, rows, eligible, assembler, prior, known, stubs):
    """A cached pair needs the same source, COFF, bindings and ownership as a new one."""
    pack, ids = meta['pack'], set(meta['packed'])
    require(ids and len(ids) == len(meta['packed']) and ids <= eligible, 'Unexpected packed methods')
    refs = {Path(r['path']): r for r in meta['artifacts']}
    data = checked(refs[folder / 'methods.asm']).read_bytes()
    pair = pack['pair']
    require(sha256(data).hexdigest() == pair['projected_sha256']
            and pair['assembler_sha256'] == assembler['digest']['sha256']
            and pair['normalized_sha256'] == pair['paired_sha256'], 'Mismatched pack provenance')
    raw = refs[folder / 'objects/actual.obj']
    for ref in (raw, refs[folder / 'objects/canonical.obj']):
        require(B.PAIR._normalized(checked(ref)) == pair['normalized_sha256'], 'Unmatched raw machine pair')
    exports, imports = B.COFF.link_symbols(checked(raw))
    labels = {f'boom_m{uid}{suffix}' for uid in ids for suffix in ('', '_body')}
    require(exports == labels == set(pack['exports']) and imports == set(pack['imports'])
            and imports <= known | prior and not labels & (known | prior)
            and labels & stubs == set(meta['retire']), 'Unresolved dependency or conflicting pack')
    spans = B.SPANS.procedure_spans(data)
    require(labels == spans.keys(), 'Unexpected assembly procedures')
    procs = {name: data[a:b].decode('ascii') for name, (a, b) in spans.items()}
    require({k: sha256(v.encode('ascii')).hexdigest() for k, v in procs.items()} == pack['procedure_hashes'],
            'Different procedure hash')
    with zipfile.ZipFile(checked(refs[folder / 'methods.zip'])) as archive:
        replay = json.loads(archive.read('replay.json'))
    methods = {m['UID']: m for m in replay['original_methods'] if m['UID'] in ids}
    require(replay['verified'] and methods.keys() == ids, 'Incomplete original method replay')
    for uid, method in methods.items():
        row = rows[uid]
        request = row['request']
        require(method['access'] == row['access'] and method['name'] == request['name']
                and method['descriptor'] == request['descriptor'] and method['Class'] == request['class_id']
                and method['Class_SHA256'] == request['class_sha256']
                and method['Code_SHA256'] == request['code_sha256'] == sha256(bytes.fromhex(method['Code_hex'])).hexdigest()
                and not method['deferred_types'] and not method['original_handlers']
                and B.bindings_ready(method, row.get('adapters', [])), 'Ineligible original method')
        for adapter in row.get('adapters', []):
            require(adapter['call']['label'] in imports and known.issuperset(adapter['symbols']),
                    'Unproven dispatch owner')
    return raw, data, methods, procs


def frame_contracts(traces, methods, classes, read_class):
    """Resolve each owner through its original archive, including dependency libraries."""
    grouped = defaultdict(list)
    require(len(traces) == len(methods) and {r['id'] for r in traces} == methods.keys(),
            'Incomplete original frame selection')
    for row in traces:
        grouped[row['class_id']].append(row)
    contracts = []
    for cid, rows in sorted(grouped.items()):
        cls = classes[cid]
        blob = read_class(cls)
        digest = sha256(blob).hexdigest()
        require(cls['id'] == cid and digest == cls['origin']['sha256'], 'Different frame Class origin')
        owner, members = FRAMES.original_methods(blob)
        for row in rows:
            method = methods[row['id']]
            slot = method['declared_slot']
            require(method['Class'] == cid and digest == method['Class_SHA256']
                    and 0 <= slot < len(members) and cls['method_ids'][slot] == row['id']
                    and row['code_length'] == len(bytes.fromhex(method['Code_hex']))
                    and row['flags'] == FRAMES.flags(owner, members[slot], True, False, False),
                    'Original Java frame flags or length differ')
        contracts.append(dict(Class=cls, bytes=blob, traces=rows))
    return contracts


class Assembly:
    def __init__(self, args):
        self.folder = args.output / 'runtime'
        self.folder.mkdir()
        self.assembler = artifact(args.ml64)
        self.reserve = args.reserve_mib << 20
        self.units = []
        self.owners = {}

    def pair(self, role, data, *, old=None, raw=None, policy=None, removed=(), added=()):
        """Require exact symbol deltas in addition to full normalized object equality."""
        digest = sha256(data).hexdigest()
        path = self.folder / role
        pair = B.PAIR.build(checked(self.assembler), path, data, expected_sha256=digest,
                            reserve_bytes=self.reserve, object_budget=max(len(data) * 2, 8 << 20))
        (path / 'unit.asm').write_bytes(data)
        obj = artifact(path / 'actual.obj')
        unit = dict(role=role, previous=old, object=obj, canonical_object=artifact(path / 'canonical.obj'),
                    assembly=artifact(path / 'unit.asm'), projected_sha256=digest, complete_COFF_equal=True,
                    pair=write(path / 'pair.json', pair))
        exports, imports = B.COFF.link_symbols(checked(obj))
        before, required = B.COFF.link_symbols(checked(old or raw))
        require(set(removed) <= before and exports == before - set(removed), 'Changed exports in ' + role)
        if raw:
            require(old is None and not removed and not added and policy['projected_sha256'] == digest
                    and imports == required | {GUARDS.STACK.HELPER.decode('ascii')}, 'Stack adapter changed ABI')
            require(self.owners.keys().isdisjoint(exports), 'Multiple method owners')
            self.owners.update(dict.fromkeys(exports, obj))
            unit.update(raw_object=raw, policy=policy)
            imports = required
        else:
            require(old and imports == required | set(added), 'Changed runtime imports in ' + role)
        unit.update(exports=sorted(exports), imports=sorted(imports))
        self.units.append(unit)
        print('paired', role, len(exports), 'definitions', flush=True)
        return unit

    def packs(self, report, context):
        _, _, rows, _, _, _, groups, _, known, stubs = context
        eligible = {uid for group in groups for uid in group}
        methods, procs = {}, {}
        for index, ref in enumerate(report['batches']):
            meta = read(ref)
            if not meta['packed']:
                continue
            raw, data, fresh, texts = confirm_pack(meta, checked(ref).parent, rows, eligible,
                                                   self.assembler, self.owners.keys(), known, stubs)
            guarded, policy = GUARDS.STACK.project(data, len(fresh))
            role = f'guarded-original-pack-{index:04d}'
            self.pair(role, guarded, policy=policy, raw=raw)
            methods.update(fresh)
            procs.update(texts)
        require(len(methods) == report['packed'] and len(self.owners) == 2 * len(methods), 'Incomplete packs')
        return methods, procs

    def retire(self, owners, methods, expected):
        receipts = {}
        removed = set()
        for role in (CTOR, ORDINARY):
            unit, parent = owners[role]
            exports, _ = B.COFF.link_symbols(checked(unit['object']))
            names = exports & self.owners.keys()
            if not names:
                continue
            model, source = None, None
            if role == CTOR:
                for item in read(parent)['inputs']:
                    if Path(item['path']).name == 'constructor-model.json':
                        candidate = read(item)
                        if {row['symbol'] for row in candidate['rows']} == {s for s in exports if B.METHOD.fullmatch(s)}:
                            model, source = candidate, item
                            break
                require(model, 'No verified matching constructor stop model')
            confirm_retirement(role, names, methods, model)
            data, evidence = retire_bank(role, original_text(unit), names, model)
            self.pair(role, data.encode('ascii'), old=unit['object'], removed=names)
            receipts[role] = dict(evidence, model=source, owner=parent)
            removed.update(names)
        require(removed == expected, 'Retired symbols differ from the COFF plan')
        return receipts

    def frames(self, owners, methods, classes, record):
        trace, _ = owners[TRACES]
        rom, parent = owners[ROM]
        traces = TRACE.original_trace_rows(original_text(trace), list(methods))
        with zipfile.ZipFile(checked(record['jar'])) as jar:
            contracts = frame_contracts(traces, methods, classes, lambda cls: jar.read(cls['origin']['jar_entry']))
        require(rom['assembly']['digest']['sha256'] == rom['projected_sha256'], 'Different frame ROM')
        plan, records = STE.project(rom, contracts)
        detail = plan['detail']
        require(detail['old_rows'] == read(record['pe'])['STE_rows'] and plan['exact_complete_source_inverse']
                and len(records) == len(methods) and detail['added_UIDs'] == sorted(methods),
                'Missing stack trace frames')
        self.pair(ROM, plan.pop('text').encode('ascii'), old=rom['object'],
                  added={f'boom_trace_method{uid}' for uid in methods})
        return dict(plan, owner=parent, trace=trace['assembly'])

    def directory(self, owners, methods, selection, procs):
        ordinary = [m for m in methods.values() if m['name'] != '<init>']
        if not ordinary:
            return dict(promoted=[])
        old, parent = owners[DIRECTORY]
        # A retained call-target directory can be a full snapshot or the
        # original snapshot followed by a verified generated-member append.
        for ref in read(parent)['inputs']:
            path = Path(ref['path'])
            if path.name == 'verification.json' and path.parent.name.startswith('members-'):
                inputs = read(ref)
                if inputs['verified'] and inputs['roles']['MHCT'] == DIRECTORY:
                    ready = read(inputs['pre_member_MHCT_model'])
                    require(ready['verified'] and ready['assembly'] == inputs['pre_member_MHCT'],
                            'Unmatched method directory snapshot')
                    model = read(ready['model'])
                    delta = read(inputs['MHCT_delta'])
                    model = dict(delta, rows=model['rows'] + delta['rows'])
                    patch = read(inputs['components'])['components']['MHCT']
                    data = MEMBERS.materialize('MHCT', checked(ready['assembly']).read_bytes(), patch)
                    if sha256(data).hexdigest() == old['projected_sha256']:
                        break
            elif path.name in ('ready-final.json', 'current-ready.json'):
                ready = read(ref)
                if ready['verified'] and ready['assembly']['digest']['sha256'] == old['projected_sha256']:
                    model, data = read(ready['model']), checked(ready['assembly']).read_bytes()
                    break
        else:
            raise ValueError('No source matching the linked method directory')
        texts = {name: procs[name] for m in ordinary
                 for name in (f"boom_m{m['UID']}", f"boom_m{m['UID']}_body")}
        after, updated, proof = READY.project(data.decode('ascii'), model, selection, ordinary, texts)
        ids = sorted(m['UID'] for m in ordinary)
        require(sorted(p['UID'] for p in proof['promoted']) == ids
                and READY.counts(updated['rows'])['ready'] == READY.counts(model['rows'])['ready'] + len(ids),
                'Incomplete method directory promotion')
        self.pair(DIRECTORY, after.encode('ascii'), old=old['object'], added={f'boom_m{i}' for i in ids})
        return dict(promoted=ids, owner=parent, source=ref, previous_sha256=proof['previous_SHA256'],
                    candidate_sha256=proof['candidate_SHA256'], counts=updated['row_counts'],
                    model=write(self.folder / 'method-targets.json', updated))

    def compose(self, image, count):
        previous = read(image['guard_plan'])
        require(previous['objects'] == image['objects'] and previous['sites'] == image['guard_sites'],
                'Different physical stack guard parent')
        additions = [u['role'] for u in self.units if not u['previous']]
        slots = GUARDS.compose(previous, self.units, required_roles={u['role'] for u in self.units},
                               additions=additions)
        require(slots['sites'] == previous['sites'] + count, 'Lost Java depth guards')
        # Keep the ordered physical records once, without duplicating symbol lists in the receipt.
        slots.pop('selection')
        return dict(slots, verified=True, previous_plan=image['guard_plan'], protected_units=self.units)


def build(context, translation, args):
    record, classes, rows, _, _, _, _, _, _, stubs = context
    report = read(translation)
    require(report['verified'] and not report['procedure_review']['review']
            and report['packed'] and not any(report[k] for k in B.FLAGS), 'Expected reviewed unlinked code')
    image = read(record['image'])
    owners = find_owners(record, image)
    stage = Assembly(args)
    methods, procs = stage.packs(report, context)
    expected = stubs & stage.owners.keys()
    require(len(expected) == report['retirement_candidates'], 'Inconsistent retirement list')
    banks = stage.retire(owners, methods, expected)
    patch, selection = selection_patch(record, methods, procs, expected, classes)
    require(patch['retired'] == banks.get(ORDINARY, {}).get('removed', []) and not patch['pending'],
            'Physical generic stops do not match the exact retired selection')
    patch_ref = write(stage.folder / 'selection-patch.json', patch)
    directory = stage.directory(owners, methods, selection, procs)
    del selection, procs, patch
    frames = stage.frames(owners, methods, classes, record)
    home = None
    if args.main_owner:
        home = B._load('boom-aot-home').project(stage, image, record, artifact(args.main_owner))
    plan = stage.compose(image, len(methods))
    adapters = {str(uid): rows[uid]['adapters'] for uid in methods if rows[uid].get('adapters')}
    summary = dict(methods=len(methods), reused_dispatch_methods=len(adapters),
                   retired=len(expected), promoted=len(directory['promoted']), new_frames=len(frames['detail']['added_UIDs']),
                   new_stack_guards=plan['sites'] - image['guard_sites'])
    receipt = write(stage.folder / 'verification.json', dict(
        verified=True, translation=translation, selection=patch_ref, directory=directory, frames=frames,
        parent=record['image'], pe=record['pe'], banks=banks, dispatch=adapters, counts=summary,
        assembler=stage.assembler, home=home, guard_plan=write(stage.folder / 'guards.json', plan), **B.FLAGS))
    print('runtime', summary, flush=True)
    retained = {uid for uid, row in rows.items() if row['selected']}
    require(len(retained) == record['counts']['linked'], 'Missing prior vanilla method coverage')
    return B._load('boom-aot-link').link(receipt, args, retained)
