//! Unsafe can reach instance fields without a bytecode field reference.
//! Reserve their ordinary receiver maps in the client image. The original
//! Java call and the runtime's name, cookie and receiver checks stay intact.
use super::{
    original_replay::ReplaySession,
    symbolic::{Constant, Instruction},
    translation_ir::Class,
};
use std::collections::{BTreeMap, BTreeSet};

fn field_lookup(c: &Constant) -> bool {
    matches!(c, Constant::Method { owner, name, descriptor, interface: false }
        if owner == "jdk/internal/misc/Unsafe" && name == "objectFieldOffset"
            && descriptor == "(Ljava/lang/Class;Ljava/lang/String;)J")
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
        if call.opcode != 182
            || !call
                .constant()
                .and_then(|k| constants.get(&k))
                .is_some_and(field_lookup)
        {
            continue;
        }
        // Only narrow the demand when the arguments are consecutive
        // instructions in this block. At a join the previous instruction
        // is not necessarily the producer of the value on the stack.
        let name = match code[..n].last().and_then(literal) {
            Some(Constant::StringUtf16(s)) if !block_starts.contains(&n) => Some(s.as_slice()),
            _ => None,
        };
        if name.is_some() && n >= 2 && !block_starts.contains(&(n - 1)) {
            if let Some(Constant::Class(owner)) = literal(&code[n - 2]) {
                visit(owner, name);
                continue;
            }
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
        || !class.constants.values().any(field_lookup)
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
