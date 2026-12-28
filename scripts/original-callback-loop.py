"""Drive original callback precompilation from successive verified x64 imports.

New method bodies, dispatch receivers, class initializers and Lambda handles
share one request set. Only a compiled and paired body can extend the walk.
A drained queue does not establish that the program can link or run.
"""
from contextlib import ExitStack
from pathlib import Path
import json


def _merge(require, target, rows):
    for row in rows:
        uid = row['method_id']
        require(type(uid) is int and uid >= 0 and target.setdefault(uid, row) == row,
                'Different identities for one requested method')


def _next(require, requested, available, failed):
    ready, blocked = [], []
    for uid, row in sorted(requested.items()):
        if uid in available:
            require(available[uid] == row, 'Different previously compiled callback method')
        else:
            (blocked if uid in failed else ready).append(row)
    return ready, blocked


class Queue:
    def __init__(self, entry, sources, previous, stop, batches, *, known, diagnostic_symbols,
                 read_assembly, open_coff):
        self.entry, self.sources, self.previous, self.stop = entry, sources, previous, stop
        self.known, self.diagnostics = known, diagnostic_symbols
        self.read_assembly, self.open_coff = read_assembly, open_coff
        self.require = entry.require
        self.require(stop['verified'] and not stop['implementation_observed']
                     and stop['factories'] and stop['factories'][0]['observed'], 'Expected observed factory')
        self.code = entry._load('original-callback-imports')
        self.coff = entry._load('original-callback-import-coff')
        self.reader = entry._load('original-replay-reachability')
        self.classes = entry._load('original-entry-class-batch').ClassRequirements(entry.D, sources, previous)
        self.dispatch = entry._load('original-replayed-dispatch')
        self.cache = self.dispatch.Discovery(sources, previous, entry.Q.V.I._cache(sources))
        origins = entry._implementations(sources, previous, stop)
        self.roots = entry._requests(list(origins.values()))
        self.seeds, self.initializers, self.sites = {}, {}, {}
        _merge(self.require, self.seeds, self.roots)
        self.replay = self.reader.Replay(sources, (), read_assembly)
        self.methods, self.units, self.facts, self.reached = {}, {}, {}, {}
        self.special, self._checked = {}, {}
        self.failed = set()
        self.extend(batches)

    def extend(self, batches):
        batches = tuple(batches)
        for source, machine in batches:
            self.require(all(source[key] == self.stop[key] == machine.get(key, self.stop[key])
                             for key in ('actual_build', 'actual_PE')), 'Different callback program')
        group = self.reader.Replay(self.sources, batches, self.read_assembly)
        self.require(not self.replay.requests.keys() & group.requests.keys(), 'Repeated callback provider')
        self.methods.update((m['UID'], m) for src, _ in batches for m in src['original_methods'])
        self.units.update((u['UID'], u) for _, machine in batches for u in machine['units'])
        self.replay.requests.update(group.requests)
        self.replay.allowed.update(group.allowed)
        self.replay.proofs.update(group.proofs)
        self.failed.update(group.failed)
        self.failed.difference_update(self.replay.requests)
        self.replay.failed = sorted(self.failed)
        self.require(self.replay.requests.keys() == self.methods.keys() == self.units.keys(),
                     'Incomplete callback batch')

    def _special(self, uid, label):
        """Array clone and signature-polymorphic calls also use invokevirtual labels."""
        key = str(uid), label
        if key in self._checked:
            return self._checked[key]
        method = self.methods[uid]
        rows = [r for r in method['bindings'] if r['label'] == label]
        self.require(rows and all(r == rows[0] for r in rows), 'Missing or conflicting original binding')
        binding = rows[0]
        self.require(binding['caller_class'] == method['Class'] and binding['caller_method'] == uid
                     and label == f"boom_batch_call_{method['Class']}_{binding['constant']}_{binding['opcode']}",
                     'Different invocation origin')
        if binding['kind'] == 'virtual_dispatch':
            self._checked[key] = False
            return False
        code = self.entry.D.CODE
        host = self.sources.classes[method['Class']]
        caller, raw, body = code._method(self.sources, host, method['declared_slot'], self.previous['selected_methods'])
        self.require(caller['UID'] == uid and body and binding['opcode'] == 182
                     and binding['kind'] in ('array_clone', 'signature_polymorphic_native'),
                     'Unsupported virtual binding')
        ops = [op for op in code.IR.stream(body['bytes']) if op['opcode'] == 182
               and op['operand']['Constant'] == binding['constant'] and op['pc'] in method['emitted_PCs']]
        self.require(len(ops) == len(rows), 'Missing original non-dispatch invocation')
        for op in ops:
            edge, target = code._resolve(self.sources, self.previous['selected_methods'], caller, raw, op)
            self.require(target is None and edge['kind'].replace('-', '_') == binding['kind']
                         and edge['member']['descriptor'] == binding['descriptor']
                         and edge.get('target') == binding['resolved_method']
                         and edge.get('array_type') == binding.get('array_type'),
                         'Different array clone type or polymorphic declaration')
        self.special.setdefault(label, {})[str(uid)] = dict(binding=binding, PCs=[op['pc'] for op in ops])
        self._checked[key] = True
        return True

    def _discover(self, fresh):
        entry, sources = self.entry, self.sources
        rows, facts = self.code._originals(entry, sources, self.previous, self.methods, self.units, fresh)
        self.facts.update(facts)
        self.reached.update(zip(fresh, entry._requests(rows), strict=True))
        initial = self.classes.collect(list(self.reached.values()), rows, replay=self.replay)
        _merge(self.require, self.initializers, entry._requests(initial))
        _merge(self.require, self.seeds, self.initializers.values())
        additions = self.coff.dynamic_units(
            entry, sources, self.previous, facts, {i: self.units[i] for i in fresh},
            available=self.replay.requests, open_coff=self.open_coff, known=self.known)
        for label, site in additions['sites'].items():
            identity = {k: v for k, v in site.items() if k != 'positions'}
            existing = self.sites.setdefault(label, dict(identity, positions=[]))
            self.require(all(existing.get(k) == v for k, v in identity.items())
                         and existing.keys() == site.keys(), 'Different shared dynamic constant')
            existing['positions'].extend(site['positions'])
            if 'request' in site and not site['installed']:
                _merge(self.require, self.seeds, [site['request']])

    def scan(self):
        """Revisit imports after a batch, reading only newly reached original bodies."""
        walk, pending = None, None
        while True:
            roots = self.replay.scheduled(list(self.seeds.values()))
            if not roots:
                break
            walk = self.code._walk(self.require, roots, self.units, self.known, self.diagnostics,
                                   self.previous, self.cache, special=self._special)
            fresh = [uid for uid in walk['method_ids'] if uid not in self.reached]
            self.require(self.reached.keys() <= set(walk['method_ids']), 'Dropped reachable callback')
            if fresh:
                self._discover(fresh)
            if not (self.seeds.keys() & self.units.keys()) - self.reached.keys():
                break
        requested = self.seeds.copy()
        if walk and walk['missing_ids']:
            pending = self.code.missing_requests(self.entry.D.CODE, self.sources, self.previous,
                                                 [self.units[i] for i in walk['method_ids']], walk, self.cache)
            _merge(self.require, requested, pending['compiler_requests'])
        ready, failed = _next(self.require, requested, self.replay.requests, self.failed)
        self.require(all(self.replay.requests[i] == row for i, row in self.reached.items()),
                     'Reached method differs from its precompiled request')
        return dict(compiler_requests=ready, prior_failures=failed, missing_methods=pending,
                    reached=len(self.reached), initializers=len(self.initializers), classes=len(self.classes.added),
                    dynamic_sites=len(self.sites), walk=walk)

    def result(self, status, scans, last, *, unresolved=None):
        pending = self.cache.pending()
        verified = None
        if pending['sites'] and unresolved is None:
            verified = self.dispatch.confirm_discovery(
                self.sources, self.previous, [self.methods[i] for i in self.reached],
                [self.units[i] for i in self.reached], pending)
        return dict(status=status, roots=self.roots, scans=scans, latest=last,
                    recovered_dispatch=pending, confirmed_dispatch=verified, special_calls=self.special,
                    sites=self.sites, methods=self.facts, initializers=list(self.initializers.values()),
                    required_classes=[self.classes.added[k] for k in sorted(self.classes.added)],
                    pending_definition=unresolved, runtime_admission_complete=False, actual_graph_installed=False,
                    linked=False, executed=False, full_game_ready=False)


def drive(queue, *, compile_group, max_batches, max_methods):
    """Advance only using verified results and preserve partial and failed work for resumption."""
    require = queue.require
    require(type(max_batches) is int and max_batches >= 0 and type(max_methods) is int and max_methods >= 0,
            'Explicit nonnegative launch compilation limits required')
    scans, submitted, last = [], set(), None
    while True:
        try:
            last = queue.scan()
        except queue.reader.PendingDefinition as exc:
            return queue.result('pending-definition', scans, None, unresolved=exc.detail)
        requested = last['compiler_requests']
        if not requested:
            return queue.result('no-new-code', scans, last)
        if len(scans) == max_batches or len(submitted) == max_methods:
            return queue.result('budget', scans, last)
        rows = queue.entry.D.REPLAY._partitions(requested[:max_methods - len(submitted)])[0]
        wanted = {r['method_id'] for r in rows}
        require(wanted and len(wanted) == len(rows) and not submitted.intersection(wanted),
                'Repeated original callback submission')
        submitted.update(wanted)
        source, machine = compile_group(len(scans), rows, last)
        emitted, failed = source['original_methods'], source['failed_methods']
        require(len(emitted) + len(failed) == len(rows) and {m['UID'] for m in emitted + failed} == wanted,
                'Compiler did not account for each requested callback exactly once')
        scans.append(dict(index=len(scans), requested=[r['method_id'] for r in rows],
                          emitted=len(emitted), failed=[m['UID'] for m in failed],
                          reached=last['reached'], initializers=last['initializers'], classes=last['classes'],
                          dynamic_sites=last['dynamic_sites']))
        if not emitted:
            require(machine is None, 'Rejected methods must not supply an object')
            queue.failed.update(wanted)
            continue
        queue.extend([(source, machine)])
        require(queue.replay.scheduled(rows) == [r['method_id'] for r in rows if r['method_id'] not in queue.failed],
                'Compiled callback differs from requested source')


def compile_queue(queue, *, work, compiler_options, assembly_options, max_batches, max_methods,
                  on_batch=None, before_batch=None):
    """Use one hidden Rust process and two independent ML64 assemblies per successful method."""
    replay = queue.entry.D.REPLAY
    assembly = queue.entry._load('original-replay-assembly')
    work = Path(work).absolute()
    with ExitStack() as stack:
        session = None

        def run(index, rows, plan):
            nonlocal session
            if before_batch is not None:
                before_batch(index, rows, plan)
            if session is None:
                work.mkdir()
                session = stack.enter_context(replay.ReplayStream(work=work / 'compiler', **compiler_options))
            compiled = session.compile(rows)
            source = dict(compiled['candidate'], actual_build=queue.stop['actual_build'],
                          actual_PE=queue.stop['actual_PE'])
            paired = None
            if source['original_methods']:
                report = json.loads(compiled['report'].read_bytes())
                paired = assembly.assemble_prefetch(
                    source, [report], work=work / f'objects-{index:04d}', known=queue.known,
                    diagnostics=queue.diagnostics, **assembly_options)
            if on_batch is not None:
                on_batch(index, rows, plan, compiled, source, paired)
            return source, paired['paired_candidates'] if paired else None

        return drive(queue, compile_group=run, max_batches=max_batches, max_methods=max_methods)
