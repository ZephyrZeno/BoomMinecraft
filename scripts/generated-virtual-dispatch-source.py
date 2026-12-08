"""Reusable offline ordinary-virtual dispatch projection and MASM rendering.

The original verify-batch-dispatch.Model supplies resolution/selection with
interface=False. Every original normal-layout descendant participates, including
unselected implementations and error rows. Only the receiver ancestries' raw
method declarations are read; no methods-plan or Sources object is required.

Classes, layout coverage and read_class must describe one immutable, verified
source epoch. Local shape/digest checks do not certify that epoch, normal-layout
authenticity, source access, module/loader constraints, annotations, generated
caller Class bytes, target availability, or a linked graph. Those are caller
admission obligations. In particular metadata projection grants no nonpublic
access and implements no CallerSensitive or signature-polymorphic adaptation.

Rendering uses the existing DSPV1 table/constraints and ASM virtual kernel ABI.
It initializes no class, defines no kernel/root/Java Frame, and changes no legacy
numeric table ID. Do not concatenate full rendered modules sharing a table:
batch consumers must emit each declaration table once and each distinct
symbolic-owner/receiver-constraint thunk once, checking duplicate facts exactly.
"""
import hashlib
import importlib.util
from pathlib import Path
import re


def _module(name):
    path = Path(__file__).resolve().with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('generated_virtual_' + name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


_DISPATCH = _module('verify-batch-dispatch')
_HIERARCHY = _module('verify-batch-metadata')
_CLASS = _module('verify-translation-ir')


def _require(value, message):
    if not value:
        raise ValueError(message)


class VirtualDispatchProjector:
    """Share one original Class/layout universe and raw-declaration cache.

    read_class(class_row) returns the locked original Class bytes. layout_rows
    is the complete ordered original layout inventory; candidate=None retains
    its original omitted-layout meaning. array_type_ids, when supplied, must
    come from that same verified source array universe, never guessed IDs.
    Inputs must not be mutated during the session. No selection/readiness
    filtering is accepted here: the caller evaluates every emitted target.
    """

    def __init__(self, classes, layout_rows, read_class, *, array_type_ids=()):
        _require([row['id'] for row in classes] == list(range(len(classes))),
                 'Complete dense original Class headers required')
        owned = [mid for row in classes for mid in row['method_ids']]
        _require(len(set(owned)) == len(owned) and
                 (not owned or max(owned) + 1 == len(owned)),
                 'Complete unique dense original method ownership required')
        self.classes, self.read_class = classes, read_class
        self.array_type_ids = frozenset(array_type_ids)
        _require(all(isinstance(i, int) and i >= len(classes) for i in self.array_type_ids),
                 'Array identities must be outside original Class IDs')
        lookup, ancestry, parents, omitted = _HIERARCHY.source_model(classes)
        self.layout_ids = set()
        count = 0
        for count, row in enumerate(layout_rows, 1):
            _require(row['class_id'] == count - 1, 'Ordered complete layout coverage required')
            if row['candidate'] is not None:
                self.layout_ids.add(count - 1)
        _require(count == len(classes), 'Layout universe differs from original Classes')
        model = self._model = object.__new__(_DISPATCH.Model)
        model.classes, model.lookup = classes, lookup
        model.ancestry, model.parents, model.omitted = ancestry, parents, omitted
        model.root = lookup('bootstrap', 'java/lang/Object')
        model.methods = [{} for _ in classes]
        model.indices = {}
        # Unread declarations are explicit None, not invented method records.
        model.inventory = [None] * len(owned)
        self.raw_class_facts = {}

    def _include(self, ids):
        model = self._model
        for cid in sorted(set(ids) - self.raw_class_facts.keys()):
            row = self.classes[cid]
            blob = self.read_class(row)
            _require(isinstance(blob, bytes) and
                     hashlib.sha256(blob).hexdigest() == row['origin']['sha256'],
                     'Locked original Class bytes differ')
            source = _CLASS.Source(blob)
            _require((source.name, source.access, source.parent, source.interfaces) ==
                     (row['name'], row['access'], row['superclass'], row['interfaces']) and
                     len(source.methods) == len(row['method_ids']),
                     'Raw Class hierarchy/access/method ownership differs')
            for slot, (mid, method) in enumerate(zip(row['method_ids'], source.methods)):
                key = method['name'], method['descriptor']
                _require(key not in model.methods[cid], 'Duplicate original method signature')
                code = source.code(method)
                digest = hashlib.sha256(code['bytes']).hexdigest() if code else None
                model.inventory[mid] = (cid, *key, row['origin']['sha256'], digest,
                    len(code['bytes']) if code else 0, code['max_locals'] if code else 0,
                    code['max_stack'] if code else 0, method['access'])
                model.methods[cid][key] = mid
                model.indices[mid] = slot
            self.raw_class_facts[cid] = dict(class_id=cid, name=row['name'], origin=row['origin'],
                raw_bytes=len(blob), complete_declared_methods=len(source.methods))

    def project(self, symbolic_owner, name, descriptor, *, receiver_constraint=None, interface=False):
        """Return complete nominal virtual(false) rows and raw target facts.

        Private, static and special declarations are outside this ordinary
        virtual API. Abstract/error/native facts are preserved, not certified
        as executable. Nonpublic ordinary access still requires a separate
        original-source contract; no public/member guard is weakened here.
        """
        model = self._model
        owner = symbolic_owner
        _require(type(interface) is bool and isinstance(owner, int) and owner in model.ancestry and
                 bool(self.classes[owner]['access'] & 0x200) == interface,
                 'Original symbolic owner must match the virtual/interface invocation kind')
        _require(not name.startswith('<'), 'Special invocation requires its own protocol')
        constraint = owner if receiver_constraint is None else receiver_constraint
        if constraint in self.array_type_ids:
            _require(owner == model.root, 'Array receiver constraint requires Object owner')
        else:
            _require(constraint in model.ancestry and owner in model.ancestry[constraint],
                     'Receiver constraint must preserve the symbolic owner')
        descendants = [cid for cid in range(len(self.classes))
                       if cid in model.ancestry and owner in model.ancestry[cid]]
        receivers = [cid for cid in descendants if cid in self.layout_ids and
                     not self.classes[cid]['access'] & 0x200]
        _require(receivers, 'No original normal-layout receiver domain')
        relevant = set().union(*(model.ancestry[cid] for cid in receivers), model.ancestry[owner])
        self._include(relevant)
        _require(type(interface) is bool, 'Explicit virtual/interface invocation kind required')
        resolved = model.resolve(owner, name, descriptor, interface)
        _require(not model.access(resolved) & (2 | 8),
                 'Private/static declaration requires its own protocol')
        rows = []
        for receiver in receivers:
            target, error = model.select(receiver, resolved, interface)
            _require(target is None or model.inventory[target] is not None,
                     'An unread target declaration cannot be interpreted')
            rows.append(dict(receiver=receiver, target=target, error=error))
        targets = sorted({row['target'] for row in rows if row['target'] is not None})
        return dict(resolved_method=resolved, resolved_owner=model.owner(resolved),
            symbolic_owner=owner, receiver_constraint=constraint,
            name=name, descriptor=descriptor, rows=rows, receivers=receivers,
            all_nominal_descendants=descendants,
            raw_Class_ancestry_facts=[self.raw_class_facts[cid] for cid in sorted(relevant)],
            unread_method_records_never_interpreted=True,
            normal_layout_domain_unpruned_by_selection=True,
            array_target=resolved if model.owner(resolved) == model.root and
                         not model.access(resolved) & (8 | 0x400) and (not interface or model.access(resolved) & 1) else None,
            target_declarations=[self.method_fact(mid) for mid in targets])

    def method_fact(self, method):
        """Return original declaration/Code facts; no provided-body assertion."""
        _require(0 <= method < len(self._model.inventory), 'Invalid original method ID')
        row = self._model.inventory[method]
        _require(row is not None, 'Method declaration has not been read')
        return dict(method=method, class_id=row[0], name=row[1], descriptor=row[2], access=row[8],
                    Class_SHA256=row[3], Code_SHA256=row[4], normal_entry=f'boom_m{method}')


def dispatch_symbols(projection, *, label=None, scope=None):
    """Deterministic declaration table and per-constraint thunk names."""
    resolved = projection['resolved_method']
    owner, constraint = projection['symbolic_owner'], projection['receiver_constraint']
    suffix = str(resolved)
    # Original own-declared/default-constraint modules preserve their established names.
    if owner != projection['resolved_owner']:
        suffix += f'_s{owner}'
    if constraint != owner:
        suffix += f'_r{constraint}'
    result = dict(label=label or f'boom_generated_virtual_dispatch_{suffix}',
        table=f'boom_generated_virtual_table_{resolved}', rows=f'boom_generated_virtual_rows_{resolved}',
        constraints=f'boom_generated_virtual_constraints_{suffix}')
    # Multiple generated Classes may refer to the same original declaration.
    # Their entry labels alone do not disambiguate an exported table. Preserve
    # the legacy API by default; explicit scopes qualify all internal symbols.
    if scope is not None:
        _require(isinstance(scope,str)and re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*',scope),
                 'Explicit valid generated dispatch scope required')
        result.update(table=scope+'_table',rows=scope+'_rows',constraints=scope+'_constraints')
    _require(all(re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', name) for name in result.values()),
             'Invalid compiler-owned assembly symbol')
    return result


def render_virtual_dispatch(projection, *, label=None, scope=None):
    """Render one DSPV1/constraints/leaf-thunk module; no direct-call fallback."""
    names = dispatch_symbols(projection, label=label, scope=scope)
    owner, constraint = projection['symbolic_owner'], projection['receiver_constraint']
    rows, array_target = projection['rows'], projection['array_target']
    _require(rows and [row['receiver'] for row in rows] == sorted({row['receiver'] for row in rows}),
             'Complete sorted unique receiver rows required')
    _require(all(row['error'] in (0, 13, 14, 15) and
                 ((row['target'] is not None) == (row['error'] == 0)) for row in rows),
             'Original target/error row contract differs')
    targets = sorted({row['target'] for row in rows if row['target'] is not None} |
                     ({array_target} if array_target is not None else set()))
    lines = ['OPTION CASEMAP:NONE', 'EXTERN boom_batch_virtual_invoke:PROC']
    lines += [f'EXTERN boom_t{cid}:BYTE' for cid in sorted({owner, constraint})]
    lines += [f'EXTERN boom_m{mid}:PROC' for mid in targets]
    lines += [f'PUBLIC {names["label"]}', '.const', 'ALIGN 8', f'PUBLIC {names["table"]}',
        f'{names["table"]} DWORD 056445350h,1,{len(rows)},0',
        f' QWORD OFFSET {names["rows"]},' +
        (f'OFFSET boom_m{array_target}' if array_target is not None else '0'),
        ' DWORD ' + ('0' if array_target is not None else '13') + ',0', f'{names["rows"]} LABEL BYTE']
    for row in rows:
        lines += [f' DWORD {row["receiver"]},{row["error"]}', ' QWORD ' +
                  (f'OFFSET boom_m{row["target"]}' if row['target'] is not None else '0')]
    lines += ['.const', 'ALIGN 8',
        f'{names["constraints"]} QWORD OFFSET boom_t{owner},OFFSET boom_t{constraint}',
        '.code', f'{names["label"]} PROC FRAME', ' .endprolog', f' lea r8,{names["table"]}',
        f' lea r9,{names["constraints"]}', ' jmp boom_batch_virtual_invoke',
        f'{names["label"]} ENDP', 'END']
    return '\n'.join(lines) + '\n'
