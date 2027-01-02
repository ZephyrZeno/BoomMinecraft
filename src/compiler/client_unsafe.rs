//! Unsafe and VarHandle lookups can reach fields without a direct field access.
//! Reserve their ordinary receiver maps in the client image. The original
//! Java call and the runtime's name, cookie and receiver checks stay intact.
use super::{
    original_replay::ReplaySession,
    symbolic::{Constant, Instruction},
    translation_ir::Class,
};
use std::collections::{BTreeMap, BTreeSet};

enum FieldLookup {
    Offset,
    VarHandle,
}

fn field_lookup(c: &Constant) -> Option<FieldLookup> {
    let Constant::Method {
        owner,
        name,
        descriptor,
        interface: false,
    } = c
    else {
        return None;
    };
    match (owner.as_str(), name.as_str(), descriptor.as_str()) {
        (
            "jdk/internal/misc/Unsafe",
            "objectFieldOffset",
            "(Ljava/lang/Class;Ljava/lang/String;)J",
        ) => Some(FieldLookup::Offset),
        (
            "java/lang/invoke/MethodHandles$Lookup",
            "findVarHandle",
            "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;",
        ) => Some(FieldLookup::VarHandle),
        _ => None,
    }
}

// A simple Class argument consumes no preceding operand. A computed
// argument can span arbitrary code, so do not infer a literal name there.
fn class_load(constants: &BTreeMap<u16, Constant>, i: &Instruction) -> bool {
    let constant = i.constant().and_then(|k| constants.get(&k));
    match i.effective_opcode() {
        18 | 19 => matches!(constant, Some(Constant::Class(_))),
        25 | 42..=45 => true,
        178 => {
            matches!(constant, Some(Constant::Field { descriptor, .. }) if descriptor == "Ljava/lang/Class;")
        }
        _ => false,
    }
}

fn requests(
    constants: &BTreeMap<u16, Constant>,
    code: &[Instruction],
    block_starts: &BTreeSet<usize>,
    mut visit: impl FnMut(&str, Option<&[u16]>),
) {
    let literal = |i: &Instruction| {
        if matches!(i.opcode, 18 | 19) {
            return constants.get(&i.constant()?);
        }
        None
    };
    for (n, call) in code.iter().enumerate() {
        if call.opcode != 182 {
            continue;
        }
        let Some(lookup) = call
            .constant()
            .and_then(|k| constants.get(&k))
            .and_then(field_lookup)
        else {
            continue;
        };
        // Only narrow the demand when the arguments are consecutive
        // instructions in this block. findVarHandle takes an extra Class
        // after the name, typically a class literal or a primitive TYPE.
        let end = match lookup {
            FieldLookup::Offset => Some(n),
            FieldLookup::VarHandle => n
                .checked_sub(1)
                .filter(|&i| !block_starts.contains(&i) && class_load(constants, &code[i])),
        };
        let at = end
            .filter(|_| !block_starts.contains(&n))
            .and_then(|i| i.checked_sub(1));
        let name = match at.and_then(|i| literal(&code[i])) {
            Some(Constant::StringUtf16(s)) => Some(s.as_slice()),
            _ => None,
        };
        if let (Some(i), Some(name)) = (at, name)
            && i != 0
            && !block_starts.contains(&i)
            && let Some(Constant::Class(owner)) = literal(&code[i - 1])
        {
            visit(owner, Some(name));
            continue;
        }
        // ForkJoinPool and InnocuousThread keep class literals in locals.
        // Conservatively include each possible literal in this method. No
        // class is initialized and no dynamic receiver is assumed to match.
        for load in code {
            if let Some(Constant::Class(owner)) = literal(load) {
                visit(owner, name);
            }
        }
    }
}

pub(super) fn capture(
    session: &ReplaySession<'_>,
    class: &Class,
    mut emitted: impl FnMut(usize) -> bool,
    fields: &mut BTreeSet<usize>,
) {
    if class.origin.loader != "bootstrap"
        || class.origin.source_id != "jdk:java.base"
        || class.origin.generated.is_some()
        || !class.constants.values().any(|c| field_lookup(c).is_some())
    {
        return;
    }
    let catalog = session.catalog();
    for (index, method) in class.methods.iter().enumerate() {
        let Some(body) = &method.body else { continue };
        if !emitted(index) {
            continue;
        }
        let starts = body.blocks.iter().map(|b| b.first_instruction).collect();
        requests(
            &class.constants,
            &body.instructions,
            &starts,
            |owner, name| {
                let Some(id) = catalog.find(&class.origin.loader, owner) else {
                    return;
                };
                for (i, f) in catalog.nodes[id].fields.iter().enumerate() {
                    if f.access & 8 == 0
                        && name.is_none_or(|s| f.name.encode_utf16().eq(s.iter().copied()))
                    {
                        fields.insert(session.universe().field_ids[id] + i);
                    }
                }
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::symbolic::decode_stream;

    fn keys(code: &[u8], starts: &[usize], owner: &str) -> Vec<(String, Option<String>)> {
        let constants = BTreeMap::from([
            (1, Constant::Class("java/lang/Module".into())),
            (
                2,
                Constant::StringUtf16("enableNativeAccess".encode_utf16().collect()),
            ),
            (
                3,
                Constant::Method {
                    owner: owner.into(),
                    name: "objectFieldOffset".into(),
                    descriptor: "(Ljava/lang/Class;Ljava/lang/String;)J".into(),
                    interface: false,
                },
            ),
            (4, Constant::Class("java/lang/Thread".into())),
            (5, Constant::Method {
                owner: owner.into(), name: "findVarHandle".into(),
                descriptor: "(Ljava/lang/Class;Ljava/lang/String;Ljava/lang/Class;)Ljava/lang/invoke/VarHandle;".into(),
                interface: false,
            }),
            (6, Constant::Field { owner:"java/lang/Integer".into(), name:"TYPE".into(), descriptor:"Ljava/lang/Class;".into() }),
            (7, Constant::Class("java/util/concurrent/LinkedTransferQueue".into())),
            (8, Constant::StringUtf16("sweepVotes".encode_utf16().collect())),
        ]);
        let mut result = Vec::new();
        requests(
            &constants,
            &decode_stream(code).unwrap(),
            &starts.iter().copied().collect(),
            |class, name| {
                result.push((
                    class.to_owned(),
                    name.map(|n| String::from_utf16(n).unwrap()),
                ))
            },
        );
        result
    }
    const UNSAFE: &str = "jdk/internal/misc/Unsafe";
    const LOOKUP: &str = "java/lang/invoke/MethodHandles$Lookup";

    #[test]
    fn var_handle_lookup_tracks_the_owner_before_the_name_and_type() {
        for ty in [&[178, 0, 6][..], &[18, 4], &[19, 0, 4], &[43]] {
            let code = [&[18, 1, 87, 18, 7, 19, 0, 8][..], ty, &[182, 0, 5, 176]].concat();
            assert_eq!(
                keys(&code, &[0], LOOKUP),
                vec![(
                    "java/util/concurrent/LinkedTransferQueue".into(),
                    Some("sweepVotes".into())
                )]
            );
            assert!(keys(&code, &[0], "other/Lookup").is_empty());
        }
        let static_call = [18, 7, 18, 8, 178, 0, 6, 184, 0, 5, 176];
        assert!(keys(&static_call, &[0], LOOKUP).is_empty());
    }

    #[test]
    fn var_handle_lookup_does_not_narrow_across_joins_or_computed_types() {
        let mut code = [18, 1, 87, 18, 7, 18, 8, 178, 0, 6, 182, 0, 5, 176];
        let candidates = vec![
            ("java/lang/Module".into(), None),
            ("java/util/concurrent/LinkedTransferQueue".into(), None),
        ];
        for join in [4, 5] {
            assert_eq!(keys(&code, &[0, join], LOOKUP), candidates);
        }
        let mixed = keys(&code, &[0, 3], LOOKUP);
        assert_eq!(mixed.len(), 2);
        assert!(
            mixed
                .iter()
                .all(|(_, name)| name.as_deref() == Some("sweepVotes"))
        );
        code[7] = 180; // getfield consumes a receiver
        assert_eq!(keys(&code, &[0], LOOKUP), candidates);
    }

    #[test]
    fn literal_lookup_keeps_its_owner_and_name() {
        let code = [18, 4, 87, 18, 1, 19, 0, 2, 182, 0, 3, 173];
        assert_eq!(
            keys(&code, &[0], UNSAFE),
            vec![("java/lang/Module".into(), Some("enableNativeAccess".into()))]
        );
        assert!(keys(&code, &[0], "other/Unsafe").is_empty());
    }
    #[test]
    fn local_and_branch_arguments_do_not_drop_candidate_fields() {
        let code = [18, 1, 75, 18, 4, 76, 42, 18, 2, 182, 0, 3, 173];
        let names = keys(&code, &[0], UNSAFE);
        assert_eq!(names.len(), 2);
        assert!(
            names
                .iter()
                .all(|(_, n)| n.as_deref() == Some("enableNativeAccess"))
        );
        assert_eq!(
            keys(&code, &[0, 6], UNSAFE),
            vec![
                ("java/lang/Module".into(), None),
                ("java/lang/Thread".into(), None)
            ]
        );
    }
}
