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


def matching_site(stop, selection, plan):
    """Identify the earlier speculative call at the current failure PC."""
    if (selection.get('dispatch_rows_pruned') or plan.get('dispatch_rows_pruned')
            or not plan.get('virtual_lookahead_sites')):
        return None
    target = stop['target']['UID']
    if (str(target) in selection['selected_methods']
            or f'boom_m{target}' not in selection['unprovided_diagnostic_symbols']):
        return None
    for failure in stop.get('failures', ()):
        location = stop['class_failure_locations'][failure['class_id']]
        if 'generated' in location:
            continue
        host, op = location['original'], location['operation']
        uid, pc, opcode = failure['UID'], failure['PC'], op['opcode']
        if host['UID'] != uid or op['pc'] != pc or opcode not in (182, 185):
            continue
        cp = op['operand']['Interface']['constant'] if opcode == 185 else op['operand']['Constant']
        label = f"boom_batch_call_{host['ClassID']}_{cp}_{opcode}"
        site = selection['selected_dispatch_sites'].get(label)
        if (not site or site['diagnostic'] is not None or site['label'] != label
                or site['class_sha256'] != host['origin']['sha256'] or site['caller_class'] != host['ClassID']
                or uid not in site['caller_methods'] or site['constant'] != cp or site['opcode'] != opcode):
            continue
        table = selection['selected_dispatch_tables'][str(site['table'])]
        if (table['id'] != site['table'] or table['diagnostic'] is not None
                or table['resolved_method'] != site['resolved_method'] or table['interface'] != (opcode == 185)
                or _pending_target(table, {f'boom_m{target}'}) != target):
            continue
        for old in plan['virtual_lookahead_sites']:
            if (not old['observed'] and old['target'] == target and old['label'] == label
                    and old['table'] == site['table'] and old['member'] == location['member']
                    and any(row['caller'] == uid and row['PC'] == pc for row in old['occurrences'])):
                if 'declared_receivers' in old:
                    active = [r['receiver'] for r in table['rows'] if not r['error'] and r['target'] == target]
                    if not active or active != old['declared_receivers'] or site['resolved_method'] != target:
                        continue
                return dict(caller=uid, PC=pc, label=label, table=site['table'], target=target)
    return None


def complete_retained(diag, sources, selection, stop, demand, limit):
    """Include a verified virtual dependency when all successful rows agree.

    A caller need not have an installed adapter yet. The original dispatch walk
    must cover the full table and the candidate must pass the normal Code walk.
    """
    if (len(demand['compiler_requests']) >= limit or demand['deferred_UIDs']
            or demand['pending_interface_targets']
            or demand.get('dispatch_rows_pruned') is not False
            or selection.get('dispatch_rows_pruned') is not False
            or not selection.get('selected_classes') or not selection.get('unprovided_diagnostic_symbols')):
        return None
    retained = RetainedCalls(diag, selection)
    sites = {(s['caller'], s['PC']): s for s in demand['virtual_sites']}
    for edge in demand['dispatch_sources']:
        uid = edge['UID']
        if edge['status'] != 'retained' or f'boom_m{uid}' not in retained.pending:
            continue
        site = sites.get((edge['caller'], edge['PC']))
        if (not site or not site['table_selected'] or 'retained_object_table' in site
                or site['member']['interface'] or site['site'] != edge['site'] or site['table'] != edge['table']):
            continue
        table = selection['selected_dispatch_tables'].get(str(site['table']))
        if (not table or table['id'] != site['table'] or table['diagnostic'] is not None
                or table['interface'] or table['array_target'] is not None):
            continue
        rows = [row for row in table['rows'] if not row['error']]
        if (not rows or any(row['target'] != uid for row in rows)
                or [r['receiver'] for r in rows] != edge['receivers']):
            continue
        label = site['site']
        item = retained.sites.setdefault(label, dict(label=label, table=site['table'], target=uid,
                                                    member=site['member'], observed=False, occurrences=[]))
        item['occurrences'].append(dict(caller=edge['caller'], PC=edge['PC']))
    if not retained.sites:
        return None
    batch = retained.expand(sources, stop, demand, limit, nested=bool(demand['additional_virtual_ids']))
    if batch is demand:
        return None
    batch['retained_dependencies'] = dict(method_ids=batch.pop('prefetched_method_ids'),
                                          sites=batch.pop('virtual_lookahead_sites'))
    return batch


class RetainedCalls:
    def __init__(self, diag, selection):
        self.diag = diag
        self.selection = selection
        self.pending = set(selection['unprovided_diagnostic_symbols'])
        self.known = {cls['class_id'] for cls in selection['selected_classes'] if not cls.get('diagnostic')}
        self.tables = {}
        self.sites = {}

    def record(self, host, raw, caller, after, op, *, via=None, declaration=None):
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
                          and site['descriptor'] == member['descriptor']
                          and (op['pc'] > after if via is None else after is None)
                          and table['id'] == tid and table['resolved_method'] == site['resolved_method']
                          and table['interface'] == (opcode == 185) and table['diagnostic'] is None,
                          'Retained call differs from the original caller or receiver table')
        if declaration is None:
            if tid not in self.tables:
                self.tables[tid] = _pending_target(table, self.pending)
            uid = self.tables[tid]
        else:
            # This declaration is already in the prefetch batch. Keep its
            # caller even when overrides are pending. Only a later observed
            # target can qualify the corresponding object for reuse.
            if declaration != site['resolved_method'] or f'boom_m{declaration}' not in self.pending:
                return
            uid = _pending_target(table, {f'boom_m{declaration}'})
        if uid is None:
            return
        item = self.sites.setdefault(label, dict(label=label, table=tid, target=uid, member=member,
                                                 observed=False, occurrences=[]))
        self.diag.require(item['member'] == member and item['target'] == uid,
                          'Changed virtual member at repeated call')
        if declaration is not None:
            item['declared_receivers'] = [r['receiver'] for r in table['rows']
                                          if not r['error'] and r['target'] == uid]
        occurrence = dict(caller=caller, PC=op['pc'], after_PC=after)
        if via is not None:
            occurrence['via'] = via
        item['occurrences'].append(occurrence)

    def forwarder_sites(self, sources, host, peers):
        """Bind precompiled enum forwarders to already installed no-argument callers."""
        targets = {m['UID']: m for m in peers}
        selected = self.selection['selected_methods']
        # The earlier request proves the shared virtual call inside each peer.
        # Reuse also needs the incoming instruction that can actually reach it.
        for slot, uid in enumerate(host['method_ids']):
            row = selected.get(str(uid))
            if not row or row['descriptor'] != f"()L{host['name']};":
                continue
            caller, raw, code = self.diag.CODE._method(sources, host, slot, selected)
            if caller['access'] & 8 or not code or code['handlers']:
                continue
            data = code['bytes']
            if (len(data) != 6 or data[0] != 42 or data[1] not in range(2, 9)
                    or data[2] != 182 or data[5] != 176):
                continue
            cp = int.from_bytes(data[3:5], 'big')
            label = f"boom_batch_call_{host['id']}_{cp}_182"
            site = self.selection['selected_dispatch_sites'].get(label)
            if site is None or site['resolved_method'] not in targets:
                continue
            peer = targets[site['resolved_method']]
            member = dict(owner=host['name'], name=peer['name'], descriptor=peer['descriptor'], interface=False)
            self.diag.require(raw.member(cp) == member and peer['ClassID'] == host['id']
                              and peer['origin'] == host['origin'], 'Different enum forwarder declaration')
            op = next(op for op in self.diag.CODE.IR.stream(data) if op['pc'] == 2)
            self.record(host, raw, uid, None, op, via=dict(enum_forwarder=peer['UID']), declaration=peer['UID'])
        return [site for site in self.sites.values() if site['target'] in targets]

    def follow_selected(self, sources, stop, demand):
        """Scan one layer of already compiled callees reached by the demand batch."""
        selected = self.selection['selected_methods']
        requested = {row['method_id'] for row in demand['compiler_requests']}
        # A failed caller already has a precise starting PC. Do not rewind it
        # when a callee happens to call back into its initializer.
        seen = {row['UID'] for row in stop.get('failures', ())}
        for edge in demand['calls']:
            if edge['kind'] != 'selected' or edge['caller'] not in requested:
                continue
            uid = edge['target']
            if uid in seen or str(uid) not in selected:
                continue
            seen.add(uid)
            cid = selected[str(uid)]['class_id']
            host = sources.classes[cid]
            if host['origin'].get('generated'):
                continue
            self.diag.require(cid == edge['defining_class'] == host['id'] and host['method_ids'].count(uid) == 1,
                              'Selected callee differs from the original declaring class')
            item, raw, code = self.diag.CODE._method(sources, host, host['method_ids'].index(uid), selected)
            member = edge['member']
            self.diag.require(item['already_selected_Code'] and code
                              and (item['name'], item['descriptor']) == (member['name'], member['descriptor'])
                              and bool(item['access'] & 8) == (edge['opcode'] == 184),
                              'Selected callee differs from the requested method')
            via = {key: edge[key] for key in ('caller', 'PC', 'opcode', 'constant')}
            for op in self.diag.CODE.IR.stream(code['bytes']):
                if op['opcode'] in (182, 185):
                    self.record(host, raw, uid, None, op, via=via)

    def _candidates(self, sources, demand):
        wanted = {s['target'] for s in self.sites.values()} - {r['method_id'] for r in demand['compiler_requests']}
        if not wanted:
            return
        selected = self.selection['selected_methods']
        declarations = {}
        for cls in sources.classes:
            if cls['id'] not in self.known or cls['origin'].get('generated'):
                continue
            for slot, uid in enumerate(cls['method_ids']):
                if uid in wanted:
                    self.diag.require(uid not in declarations, 'Ambiguous retained method ID')
                    declarations[uid] = cls, slot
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
            yield item

    def _nested(self, sources, stop, batch, limit, positions):
        """Replay the observed root. Promoting its virtual callees to roots loses their source edges."""
        plan = self.diag.BATCH.partition(
            sources, self.selection, stop, max_methods=limit, follow_final_calls=True,
            reuse_virtual_tables=True, follow_retained=positions)
        # Adding a dependency in an earlier layer can reorder independent
        # requests. Keep the existing batch intact in that case.
        expected = batch['additional_virtual_ids'] + [positions[-1][-1]]
        if (plan['direct_method_ids'] != batch['direct_method_ids']
                or plan['additional_virtual_ids'][:len(expected)] != expected
                or any(plan[k][:len(batch[k])] != batch[k]
                       for k in ('original_method_roots', 'calls', 'virtual_sites'))):
            return None
        prior = batch['dispatch_sources']
        if len(plan['dispatch_sources']) < len(prior):
            return None
        for old, new in zip(prior, plan['dispatch_sources']):
            if old == new:
                continue
            if (old['status'] != 'retained' or old['UID'] != positions[-1][-1]
                    or new != dict(old, status='request')):
                return None
        return plan

    def expand(self, sources, stop, demand, limit, *, nested=False):
        """Try one distinct declaration at a time, then compile the accepted set once."""
        diag = self.diag
        batch = demand
        selected = []
        positions = []
        for item in self._candidates(sources, demand):
            rows = batch['compiler_requests']
            if len(rows) >= limit:
                break
            if item['UID'] in selected:
                continue
            try:
                if nested:
                    site = next(s for s in self.sites.values() if s['target'] == item['UID'])
                    first = site['occurrences'][0]
                    position = first['caller'], first['PC'], site['table'], item['UID']
                    proposed = self._nested(sources, stop, batch, limit, [*positions, position])
                    if proposed is None:
                        continue
                else:
                    extra = [{k: v for k, v in m.items() if k not in ('owner', 'loader')}
                             for m in batch['original_method_roots'][1:]]
                    proposed = diag.BATCH.partition(
                        sources, self.selection, stop, max_methods=limit, extra_roots=[*extra, item],
                        follow_final_calls=True, reuse_virtual_tables=True,
                        include_interfaces=True, reuse_interface_tables=True)
            except diag.BATCH.Q.BatchLimitExceeded:
                continue
            if proposed['deferred_UIDs'] or proposed['pending_interface_targets']:
                continue
            # An override often calls its superclass. Keep the complete set of
            # direct dependencies together and leave class initialization to
            # the normal demand path.
            added = proposed['original_method_roots'][len(rows):]
            if not added or any(root['ClassID'] not in self.known for root in added):
                continue
            active = diag._load('original-entry-class-batch')
            if not active._active_uses(diag, sources, self.selection, added) <= self.known:
                continue
            proposed.update(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                            entry=stop['actual_observation'])
            updated = diag.REPLAY.requests(stop, proposed)
            ids = [root['UID'] for root in added]
            diag.require(updated[:len(rows)] == rows and ids[0] == item['UID']
                         and [row['method_id'] for row in updated[len(rows):]] == ids
                         and proposed['calls'][:len(batch['calls'])] == batch['calls'],
                         'Virtual lookahead changed the demand batch')
            if len(updated) > limit or len(diag.REPLAY._partitions(updated)) != 1:
                continue
            if nested:
                positions.append(position)
            selected.extend(ids)
            batch = dict(demand, **proposed, compiler_requests=updated,
                         prefetched_method_ids=list(selected), factories_installed=False)
        if selected:
            batch['virtual_lookahead_sites'] = [s for s in self.sites.values() if s['target'] in selected]
        return batch
