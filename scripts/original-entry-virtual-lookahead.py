"""Prefetch original Java methods from retained virtual calls during launch.

One outstanding method in a table is a candidate for compilation. It says
nothing about the receiver at run time. Retain every dispatch and error row.
"""


def _pending_target(table, pending):
    targets = set()
    for row in table['rows']:
        uid = row['target']
        if not row['error'] and uid is not None and f'boom_m{uid}' in pending:
            targets.add(uid)
            if len(targets) > 1:
                return None
    array = table['array_target']
    if not table['array_error'] and array is not None and f'boom_m{array}' in pending:
        targets.add(array)
    return next(iter(targets)) if len(targets) == 1 else None


class RetainedCalls:
    def __init__(self, diag, selection):
        self.diag = diag
        self.selection = selection
        self.pending = set(selection['unprovided_diagnostic_symbols'])
        self.tables = {}
        self.sites = {}

    def record(self, host, raw, caller, after, op):
        opcode = op['opcode']
        cp = op['operand']['Interface']['constant'] if opcode == 185 else op['operand']['Constant']
        label = f"boom_batch_call_{host['id']}_{cp}_{opcode}"
        site = self.selection['selected_dispatch_sites'].get(label)
        if site is None or site['diagnostic'] is not None:
            return
        tid = site['table']
        table = self.selection['selected_dispatch_tables'][str(tid)]
        member = raw.member(cp)
        self.diag.require(site['label'] == label and site['constant'] == cp and site['opcode'] == opcode
                          and site['caller_class'] == host['id'] and caller in site['caller_methods']
                          and site['class_sha256'] == host['origin']['sha256']
                          and site['descriptor'] == member['descriptor'] and op['pc'] > after
                          and table['id'] == tid and table['resolved_method'] == site['resolved_method']
                          and table['interface'] == (opcode == 185) and table['diagnostic'] is None,
                          'Retained call differs from the original caller or receiver table')
        if tid not in self.tables:
            self.tables[tid] = _pending_target(table, self.pending)
        uid = self.tables[tid]
        if uid is None:
            return
        item = self.sites.setdefault(label, dict(label=label, table=tid, target=uid, member=member,
                                                 observed=False, occurrences=[]))
        self.diag.require(item['member'] == member, 'Changed virtual member at repeated call')
        item['occurrences'].append(dict(caller=caller, PC=op['pc'], after_PC=after))

    def _candidates(self, sources, demand):
        known = {cls['class_id'] for cls in self.selection['selected_classes'] if not cls.get('diagnostic')}
        wanted = {s['target'] for s in self.sites.values()} - {r['method_id'] for r in demand['compiler_requests']}
        if not wanted:
            return
        selected = self.selection['selected_methods']
        declarations = {}
        for cls in sources.classes:
            if cls['id'] not in known or cls['origin'].get('generated'):
                continue
            for slot, uid in enumerate(cls['method_ids']):
                if uid in wanted:
                    self.diag.require(uid not in declarations, 'Ambiguous retained method ID')
                    declarations[uid] = cls, slot
        active = self.diag._load('original-entry-class-batch')
        for site in self.sites.values():
            declaration = declarations.pop(site['target'], None)
            if declaration is None:
                continue
            cls, slot = declaration
            item, _, code = self.diag.CODE._method(sources, cls, slot, selected)
            member = site['member']
            if not code or item['already_selected_Code'] or item['access'] & 8:
                continue
            if (item['name'], item['descriptor']) != (member['name'], member['descriptor']):
                continue
            root = dict(item, loader=cls['origin']['loader'], owner=cls['name'])
            if active._active_uses(self.diag, sources, self.selection, [root]) <= known:
                yield item

    def expand(self, sources, stop, demand, limit):
        """Try one distinct declaration at a time, then compile the accepted set once."""
        diag = self.diag
        batch = demand
        selected = []
        for item in self._candidates(sources, demand):
            rows = batch['compiler_requests']
            if len(rows) >= limit:
                break
            extra = [{k: v for k, v in m.items() if k not in ('owner', 'loader')}
                     for m in batch['original_method_roots'][1:]]
            try:
                proposed = diag.BATCH.partition(
                    sources, self.selection, stop, max_methods=limit, extra_roots=[*extra, item],
                    follow_final_calls=True, reuse_virtual_tables=True,
                    include_interfaces=True, reuse_interface_tables=True)
            except diag.BATCH.Q.BatchLimitExceeded:
                continue
            # A speculative callee requiring another dependency walk can wait
            # for a real stop. Never omit any part of the demand closure.
            if (proposed['deferred_UIDs'] or proposed['pending_interface_targets']
                    or len(proposed['original_method_roots']) != len(rows) + 1):
                continue
            proposed.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                            entry=stop['actual_observation'])
            updated = diag.REPLAY.requests(stop, proposed)
            diag.require(updated[:-1] == rows and updated[-1]['method_id'] == item['UID']
                         and proposed['calls'][:len(batch['calls'])] == batch['calls'],
                         'Virtual lookahead changed the demand batch')
            if len(diag.REPLAY._partitions(updated)) != 1:
                continue
            selected.append(item['UID'])
            batch = dict(demand, **proposed, compiler_requests=updated,
                         prefetched_method_ids=list(selected), factories_installed=False)
        if selected:
            batch['virtual_lookahead_sites'] = [s for s in self.sites.values() if s['target'] in selected]
        return batch
