//! Connect the JDK's caller-class walk to the client's own frame records.
//! Walkers and Class[] buffers use the current client type universe. The four
//! fields are inherited and require subtype-aware field maps.
use super::{
    client_bootstrap::native_declaration,
    client_process::{Field, Spec, java},
    client_stack_frames as info,
    original_replay::ReplaySession,
    symbolic::{Constant, JavaType},
    translation_ir,
};
use crate::bytecode::ClassArchives;
use anyhow::{Context, Result, ensure};
use std::{collections::BTreeSet, fmt::Write as _};

pub(super) const FACTORY: &str = "java/lang/StackStreamFactory";
pub(super) const WALKER: &str = "java/lang/StackStreamFactory$AbstractStackWalker";
const BUFFER: &str = "java/lang/StackStreamFactory$FrameBuffer";
const FINDER: &str = "java/lang/StackStreamFactory$CallerClassFinder";
const API: &str = "java/lang/StackWalker";
pub(super) const CHECK: Spec = (FACTORY, "checkStackWalkModes", "()Z", 0x10a, 0);
pub(super) const FIRST: Spec = (
    WALKER,
    "callStackWalk",
    "(JILjdk/internal/vm/ContinuationScope;Ljdk/internal/vm/Continuation;II[Ljava/lang/Object;)Ljava/lang/Object;",
    0x102,
    1,
);
pub(super) const FETCH: Spec = (
    WALKER,
    "fetchStackFrames",
    "(JJII[Ljava/lang/Object;)I",
    0x102,
    2,
);
pub(super) const CALLBACK: (&str, &str, &str, u16) =
    (WALKER, "doStackWalk", "(JIIII)Ljava/lang/Object;", 2);
pub(super) const CALLBACK_SLOT: usize = 49;

pub(super) const CHECK_SERVICE: (&str, &str) = (
    "boom_stack_walk_mode_check_pool",
    "boom_stack_walk_mode_check_service",
);
pub(super) const SERVICE: (&str, &str) = (
    "boom_provider_stack_walk_pool",
    "boom_provider_stack_walk_service",
);
const IMPORTS: [&str; 3] = [
    "AcquireSRWLockExclusive",
    "ReleaseSRWLockExclusive",
    "GetCurrentThreadId",
];
const FIELDS: [Field; 4] = [
    Field {
        owner: WALKER,
        name: "thread",
        desc: "Ljava/lang/Thread;",
        access: 0x14,
    },
    Field {
        owner: WALKER,
        name: "mode",
        desc: "J",
        access: 0x14,
    },
    Field {
        owner: WALKER,
        name: "contScope",
        desc: "Ljdk/internal/vm/ContinuationScope;",
        access: 0x14,
    },
    Field {
        owner: WALKER,
        name: "continuation",
        desc: "Ljdk/internal/vm/Continuation;",
        access: 4,
    },
];

pub(super) fn maps(s: &ReplaySession<'_>) -> Result<[usize; 4]> {
    let mut ids = [0; 4];
    let receiver = java(s.catalog(), FINDER)?;
    let traverser = java(s.catalog(), info::TRAVERSER)?;
    for (slot, field) in ids.iter_mut().zip(FIELDS) {
        field.receiver_offset(s, receiver)?;
        field.receiver_offset(s, traverser)?;
        *slot = field.map_id(s)?;
    }
    Ok(ids)
}

fn integer(class: &translation_ir::Class, name: &str, access: u16) -> Result<i32> {
    let mut fields = class.fields.iter().filter(|f| f.name == name);
    let field = fields
        .next()
        .with_context(|| format!("Missing {}.{name}", class.name))?;
    ensure!(
        fields.next().is_none() && field.access == access && field.descriptor == "I",
        "Changed StackWalker constant {name}"
    );
    match field.constant_value.and_then(|i| class.constants.get(&i)) {
        Some(Constant::Int(value)) => Ok(*value),
        _ => anyhow::bail!("Missing StackWalker ConstantValue {name}"),
    }
}

#[derive(Default)]
struct Plan {
    modes: [i32; 4],
    start: i32,
    walker: usize,
    finder: usize,
    virtual_thread: usize,
    classes: usize,
    traverser: usize,
    frame_array: usize,
    skip: BTreeSet<usize>,
    fields: [usize; 4],
    first: usize,
    fetch: usize,
    callback: usize,
}

pub(super) fn kernel(
    s: &ReplaySession<'_>,
    callback: usize,
    frames: &info::Tables,
) -> Result<String> {
    let c = s.catalog();
    let factory = java(c, FACTORY)?;
    let buffer = java(c, BUFFER)?;
    let walker = java(c, WALKER)?;
    let finder = java(c, FINDER)?;
    let mut skip = BTreeSet::from([walker, java(c, API)?]);
    for node in c.nodes.iter().filter(|n| n.superclass == Some(walker)) {
        ensure!(
            node.origin.loader == "bootstrap"
                && node.origin.source_id == "jdk:java.base"
                && node.origin.generated.is_none(),
            "Invalid StackWalker implementation class"
        );
        skip.insert(node.id);
    }
    let mut plan = Plan {
        walker,
        finder,
        skip,
        classes: s
            .universe()
            .array_id(c, "bootstrap", &JavaType::field("[Ljava/lang/Class;")?)?,
        virtual_thread: java(c, "java/lang/BaseVirtualThread")?,
        fields: maps(s)?,
        traverser: frames.traverser,
        frame_array: frames.array,
        first: native_declaration(c, 0x420, FIRST)?.method,
        fetch: native_declaration(c, 0x420, FETCH)?.method,
        callback,
        ..Default::default()
    };
    s.visit_classes(
        &BTreeSet::from([factory, buffer]),
        &ClassArchives::default(),
        |class, _| {
            if class.class_id == factory {
                ensure!(
                    integer(class, "DEFAULT_MODE", 0x1a)? == 0,
                    "Changed StackWalker default mode"
                );
                plan.modes = [
                    integer(class, "FILL_CLASS_REFS_ONLY", 0x1a)?,
                    integer(class, "GET_CALLER_CLASS", 0x1a)?,
                    integer(class, "SHOW_HIDDEN_FRAMES", 0x1a)?,
                    integer(class, "FILL_LIVE_STACK_FRAMES", 0x1a)?,
                ];
            } else {
                plan.start = integer(class, "START_POS", 0x18)?;
            }
            Ok(())
        },
    )?;
    let mut text = frames.walker_mask.clone();
    text.push_str(&plan.render()?);
    text.push_str(&frames.kernel);
    Ok(text)
}

impl Plan {
    fn render(&self) -> Result<String> {
        let [refs, caller, hidden, live] = self.modes;
        ensure!(
            self.modes == [2, 4, 32, 256] && self.start == 2,
            "Unsupported JDK StackWalker protocol"
        );
        ensure!(
            self.skip.contains(&self.walker)
                && self.skip.contains(&self.finder)
                && (3..=64).contains(&self.skip.len())
                && self.skip.contains(&self.traverser)
                && BTreeSet::from([self.walker, self.finder, self.traverser]).len() == 3
                && self.classes != self.frame_array
                && BTreeSet::from(self.fields).len() == 4
                && BTreeSet::from([self.first, self.fetch, self.callback]).len() == 3,
            "Invalid StackWalker bindings"
        );
        let mut text = String::new();
        for name in IMPORTS {
            writeln!(text, "EXTERN {name}:PROC")?;
        }
        writeln!(
            text,
            "SW_SUPPORTED_MODE EQU {}\nSW_BUFFER_START EQU {}\nSW_NATIVE_FIRST EQU {}\nSW_NATIVE_FETCH EQU {}",
            refs | caller,
            self.start,
            self.first,
            self.fetch
        )?;
        // The JDK native check compares the three VM mode constants.
        // GET_CALLER_CLASS is private to the Java protocol.
        writeln!(
            text,
            ".const\nALIGN 8\nPUBLIC {0}\n{0} DWORD 0434D5753h,1,32,0,{refs},{hidden},{live},0",
            CHECK_SERVICE.0
        )?;
        writeln!(
            text,
            "boom_stack_walk_skip_classes LABEL DWORD\n DWORD {}",
            self.skip
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",")
        )?;
        text.push_str("SW_FRAME_INFO EQU 1\n");
        for (name, array, receiver) in [
            (SERVICE.0, self.classes, self.finder),
            ("sw_client_frame_pool", self.frame_array, self.traverser),
        ] {
            if name == SERVICE.0 {
                writeln!(text, "PUBLIC {name}")?;
            }
            writeln!(text, "ALIGN 8\n{name} DWORD 053574350h,1,1,128")?;
            text.push_str(" QWORD OFFSET boom_heap_ptr,OFFSET boom_trace_pool,OFFSET boom_java_class_pool,OFFSET boom_provider_thread_registry\n");
            writeln!(
                text,
                " QWORD OFFSET boom_runtime_type_map,OFFSET boom_t{},OFFSET boom_t{},OFFSET boom_stack_walk_skip_classes\n DWORD {},0",
                self.walker,
                array,
                self.skip.len()
            )?;
            for field in self.fields {
                writeln!(text, " QWORD OFFSET boom_field_map{field}")?;
            }
            writeln!(
                text,
                " QWORD OFFSET boom_m{},OFFSET boom_t{},OFFSET boom_t{}",
                self.callback, self.virtual_thread, receiver
            )?;
        }
        text.push_str(include_str!(
            "../../native/providers/stack_walk_mode_check.asm.inc"
        ));
        text.push('\n');
        text.push_str(include_str!(
            "../../native/providers/stack_walk_class_only_v2.asm.inc"
        ));
        text.push('\n');
        Ok(text)
    }
}

pub(super) fn verify(defs: &BTreeSet<String>, refs: &BTreeSet<String>) -> Result<()> {
    for name in [
        CHECK_SERVICE.0,
        CHECK_SERVICE.1,
        SERVICE.0,
        SERVICE.1,
        "boom_stack_walk_active_count",
        "boom_stack_walk_counters",
        info::ROWS,
        info::TEXT,
    ] {
        ensure!(defs.contains(name), "Missing StackWalker definition {name}");
    }
    for name in IMPORTS.into_iter().chain([
        "boom_trace_head",
        "boom_java_class_load",
        "boom_threads_current",
        "boom_runtime_type",
        "boom_type_assignable",
        "boom_client_handle_roots",
        "boom_client_handle_classes",
        "boom_java_string_intern",
        "boom_java_string_intern_pool",
        info::ROWS,
        info::TEXT,
    ]) {
        ensure!(refs.contains(name), "Missing StackWalker import {name}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::batch_compile::Symbols;

    fn plan() -> Plan {
        Plan {
            modes: [2, 4, 32, 256],
            start: 2,
            walker: 12,
            finder: 14,
            virtual_thread: 25,
            classes: 97,
            traverser: 16,
            frame_array: 98,
            skip: BTreeSet::from([12, 14, 16, 22]),
            fields: [31, 33, 41, 45],
            first: 80,
            fetch: 85,
            callback: 51,
        }
    }
    #[test]
    fn caller_walk_rejects_a_different_mode_or_buffer_contract() {
        for i in 0..4 {
            let mut p = plan();
            p.modes[i] += 1;
            assert!(p.render().is_err());
        }
        let mut p = plan();
        p.start = 1;
        assert!(p.render().is_err());
        let mut p = plan();
        p.skip.remove(&p.finder);
        assert!(p.render().is_err());
        let mut p = plan();
        p.callback = p.fetch;
        assert!(p.render().is_err());
        let mut p = plan();
        p.fields[1] = p.fields[2];
        assert!(p.render().is_err());
    }
    #[test]
    fn caller_walk_uses_catalog_identities_and_real_assembly_providers() -> Result<()> {
        let p = plan();
        let body = p.render()?;
        assert!(body.contains("DWORD 0434D5753h,1,32,0,2,32,256,0"));
        assert!(body.contains("SW_SUPPORTED_MODE EQU 6\nSW_BUFFER_START EQU 2\nSW_NATIVE_FIRST EQU 80\nSW_NATIVE_FETCH EQU 85"));
        assert!(body.contains("DWORD 12,14,16,22\n"));
        assert!(body.contains("OFFSET boom_t12,OFFSET boom_t97"));
        assert!(body.contains("OFFSET boom_m51,OFFSET boom_t25,OFFSET boom_t14"));
        assert!(body.contains("OFFSET boom_m51,OFFSET boom_t25,OFFSET boom_t16"));
        assert!(body.contains("OFFSET boom_t12,OFFSET boom_t98,"));
        assert!(body.contains("SW_FRAME_INFO EQU 1"));
        let (module, _, _) = Symbols::new()?.module(&body);
        for id in p.fields {
            assert_eq!(
                module
                    .matches(&format!("EXTERN boom_field_map{id}:BYTE"))
                    .count(),
                1
            );
        }
        for name in IMPORTS {
            assert_eq!(module.matches(&format!("EXTERN {name}:PROC")).count(), 1);
        }
        for (pool, service) in [CHECK_SERVICE, SERVICE] {
            assert!(module.contains(&format!("PUBLIC {pool}\n")));
            assert!(module.contains(&format!("{service} PROC")));
        }
        Ok(())
    }
}
