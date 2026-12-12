"""Pair one exact generated Object/int field vector with the long ASM support."""
from pathlib import Path
from types import SimpleNamespace
import importlib.util


spec = importlib.util.spec_from_file_location('long_named_contract',
                                             Path(__file__).with_name('lookup-species-long-source.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
F, S, B = M.LONG, M.SUPPORT, M.B
argument_types, return_type_id = S.argument_types, S.return_type_id


def check_fields(rows, expected):
    keys = ('constant', 'field_id', 'holder', 'declared_slot', 'storage_bytes', 'offset')
    M.require(len(rows) == len(expected) == 2 and
              {(r['name'], r['descriptor'], r['storage_bytes'], r['reference']) for r in expected} ==
              {('argL0', M.OBJECT, 8, True), ('argI1', 'I', 4, False)},
              'Exact named primitive and reference fields required')
    for row, original in zip(rows, expected):
        M.require(all(type(row[k]) is int and row[k] == original[k] for k in keys),
                  'Field identity, slot, offset or width differs from the original')
    return True


_edits = [(e['before'], e['after']) for e in S.VALIDATOR_SOURCE_INVERSE['edits']]
_edits.append(("""all(b['storage_bytes'] == 8 for b in groups.get('InstanceField', [])),
                 "Primitive instance fields are outside this support domain" """.rstrip(),
               """static_entry and check_fields(groups.get('InstanceField', []), expected_fields),
                 "Named Species_LI fields required" """.rstrip()))
_checked, FIELD_VALIDATOR_INVERSE = M.H.project(S.B._validated_slots, _edits,
    dict(_mh_mixed_descriptor=argument_types, return_type_id=return_type_id, check_fields=check_fields))


def validate(sources, namespace, carrier, definition_source):
    def replay(source, parent, request):
        return M.qualify(source, parent, request, namespace['named_holder_origin'])

    rows = F.N.read(definition_source)['field_bindings']
    validator = SimpleNamespace(_validated_slots=B.clone(_checked, expected_fields=rows))
    return B.clone(S._validate, F=B.shadow(F, qualify=replay), B=validator)(
        sources, namespace, carrier, definition_source)


_initializer = B.clone(S._assembly, validate=validate)
_render = B.clone(S.assembly, _assembly=_initializer, VALIDATOR_SOURCE_INVERSE=FIELD_VALIDATOR_INVERSE,
                  __file__=__file__)


def assembly(sources, namespace, carrier, definition_source, epoch, token, root_symbol):
    result = _render(sources, namespace, carrier, definition_source, epoch, token, root_symbol)
    result.update(named_field_Source=F.A.artifact(M.__file__), long_support_Source=F.A.artifact(S.__file__),
                  named_integer_field_is_GC_reference=False)
    return result
