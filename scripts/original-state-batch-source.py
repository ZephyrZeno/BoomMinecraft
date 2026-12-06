"""Source qualification of dependency-closed original classes without clinit.

The cached compiler state is checked against raw Class fields, constants and
initialization order. Archive/catalogue hashes are checked once before use and
again at phase completion; each Class keeps its own original digest and version.
This is an offline build helper and never executes or marks a guest class ready.
"""
from pathlib import Path
from collections import Counter
import hashlib
import heapq
import importlib.util
import json
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


A = load('state_batch_pins', 'original-source-delta.py')
S = load('state_batch_original_rules', 'class-initializer-source.py')
B = load('state_batch_original_ASM_index', 'batch-source.py')
require = A.require


class Sources(S.L.Sources):
    """Reuse immutable archive directories without repeating full-file hashes."""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.pins = {}
        self.archives = {}
        self.directory = {}
        self.pin(self.summary['frames']['original_system_catalog'])
        obj = self.lookup('bootstrap', 'java/lang/Object')
        require(obj is not None, 'Original Object defines the locked runtime feature')
        self.feature = obj['origin']['java_class_major'] - 44

    def pin(self, ref):
        key = json.dumps(ref, sort_keys=True)
        if key not in self.pins:
            A.checked(ref)
            self.pins[key] = ref
        return Path(ref['path'])

    def archive(self, source):
        if source not in self.archives:
            ref = self.archive_records.get(source)
            require(isinstance(ref, dict), 'Original archive must be locked')
            archive = zipfile.ZipFile(self.pin(ref))
            counts = Counter(archive.namelist())
            require(counts['META-INF/MANIFEST.MF'] <= 1, 'Unique original main manifest')
            main = A._manifest_main(archive.read('META-INF/MANIFEST.MF')) if counts['META-INF/MANIFEST.MF'] else {}
            versions = {}
            for name in counts:
                match = re.fullmatch(r'META-INF/versions/([1-9][0-9]*)/(.+\.class)', name)
                if match and int(match[1]) >= 9:
                    versions.setdefault(match[2], []).append((int(match[1]), name))
            self.archives[source] = archive
            self.directory[source] = counts, versions, main.get(b'multi-release', b'').lower() == b'true'
        return self.archives[source]

    def raw(self, cls):
        cid = cls['id']
        if cid in self.parsed:
            return self.parsed[cid]
        origin = cls['origin']
        require(not origin.get('generated') and not origin.get('transformed'), 'Original untransformed Class required')
        source = origin['source_id']
        if source.startswith('jdk:'):
            root = (Path(self.summary['frames']['original_system_catalog']['path']).parent / 'image').resolve()
            path = (root / origin['jar_entry']).resolve()
            require(path.is_relative_to(root) and origin['jar_entry'].startswith(source[4:]+'/'), 'Original system module and bounded Class path')
            blob = path.read_bytes()
            ref = dict(path=str(path), digest=dict(size=len(blob), sha256=origin['sha256']))
        else:
            archive = self.archive(source)
            counts, versions, enabled = self.directory[source]
            base = cls['name']+'.class'
            selected = max(((version, entry) for version, entry in versions.get(base, ()) if enabled and version <= self.feature), default=(0, base))[1]
            require(origin['jar_entry'] == selected and counts[selected] == 1, 'Exact highest eligible original multi-release Class entry')
            blob = archive.read(selected)
            ref = None
        require(len(blob) >= 8 and blob[:4] == bytes.fromhex('cafebabe') and int.from_bytes(blob[6:8], 'big') == origin['java_class_major']
                and hashlib.sha256(blob).hexdigest() == origin['sha256'], 'Original Class digest/version differs')
        if ref is not None:
            self.pins[json.dumps(ref, sort_keys=True)] = ref
        raw = S.L.I.Source(blob)
        require(raw.name == cls['name'] and len(raw.methods) == len(cls['method_ids']), 'Original Class and UID inventory differs')
        self.parsed[cid] = raw
        return raw

    def finish(self):
        try:
            for ref in self.pins.values():
                A.checked(ref)
            return list(self.pins.values())
        finally:
            for archive in self.archives.values():
                archive.close()
            self.archives.clear()


def candidates(states, previous):
    require([r['class_id'] for r in states] == list(range(len(states))), 'Complete dense original state index required')
    selected = {r['class_id']: r for r in previous['selected_classes']}
    require(len(selected) == len(previous['selected_classes']), 'Unique selected original states required')
    for cid, row in selected.items():
        require({k:v for k,v in row.items() if k != 'assembly_unit'} == {k:v for k,v in states[cid].items() if k != 'assembly_unit'},
                'Existing selected state must retain all original semantics')
    ready = {cid for cid, row in selected.items() if row['diagnostic'] is None}
    wanted = {r['class_id'] for r in states if r['class_id'] not in selected and r['diagnostic'] is None
              and r['initializer'] is None and not r.get('vm_post_initializer')}
    while True:
        available = ready | wanted
        invalid = {cid for cid in wanted if not set(states[cid]['dependencies']) <= available}
        if not invalid:
            break
        wanted -= invalid
    indegree = {cid: len(set(states[cid]['dependencies']) & wanted) for cid in wanted}
    children = {cid: [] for cid in wanted}
    for cid in wanted:
        for parent in set(states[cid]['dependencies']) & wanted:
            children[parent].append(cid)
    queue = [cid for cid, count in indegree.items() if count == 0]
    heapq.heapify(queue)
    order = []
    while queue:
        cid = heapq.heappop(queue)
        order.append(cid)
        for child in children[cid]:
            indegree[child] -= 1
            if indegree[child] == 0:
                heapq.heappush(queue, child)
    require(len(order) == len(wanted), 'Acyclic original initialization dependency graph required')
    return order


def qualify(sources, previous, *, progress=None):
    index = sources.summary['class_state']['index']
    with zipfile.ZipFile(sources.pin(index)) as archive:
        require(archive.namelist() == ['classes.jsonl'], 'Original state index schema')
        states = [json.loads(line) for line in archive.open('classes.jsonl')]
    order = candidates(states, previous)
    cache = B.Sources()
    rows = []
    for count, cid in enumerate(order, 1):
        state = states[cid]
        cls = sources.classes[cid]
        S.original_state(sources, cls, state)
        require(state['initializer'] is None, 'No Java initializer admitted by this profile')
        work = bool(state['dependencies'] or any(f['constant'] is not None for f in state['fields']))
        asm_ref = sources.summary['class_state']['units'][state['assembly_unit']]['assembly']
        proc = cache.function(sources.pin(asm_ref), 'boom_batch_initialize_'+str(cid)) if work else None
        if proc is not None:
            require('\n'.join(line.strip() for line in proc.splitlines()) == S.V.initialization_body(state),
                    'Whole original constant/dependency initialization work differs')
        rows.append(dict(class_id=cid, original_origin=cls['origin'], source_state=state, has_work=work,
                         original_assembly=asm_ref if work else None,
                         original_procedure_SHA256=hashlib.sha256(proc.encode()).hexdigest() if proc else None))
        if progress and (count % 1000 == 0 or count == len(order)):
            progress(count, len(order))
    inputs = sources.finish() + [A.artifact(__file__), *[A.artifact(m.__file__) for m in (S, S.L, S.L.I, S.L.S, S.V, B, A)]]
    return dict(verified=True, schema='original_dependency_closed_no_clinit_batch_v1', rows=rows, dependency_order=order,
                original_raw_Class_static_constants_and_dependency_order_replayed=True,
                original_cached_initialization_procedures_replayed=True, original_Java_methods_selected=0,
                new_Java_IDs=0, initialized_state_seeded=False, inputs=inputs,
                inputs_before_after_equal=True, physical_owner_and_runtime_admission_pending=True, full_game_ready=False)
