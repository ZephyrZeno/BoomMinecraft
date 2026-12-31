//! Runtime-generated PrivilegedAction for ServiceLoader.load on JDK 21.
//! Capture the real classfile. No replacement factory or JDK call is emitted.
use super::classfile::ClassFile;
use anyhow::{Context, Result, ensure};

pub(super) const SOURCE: &str = "boom:service-lambda-v1";
pub(super) const GENERATOR: &str = "jdk-service-lambda";
pub(super) const SUFFIX: &str = "$$Lambda";
pub(super) const ACCESS: u16 = 0x1030;
pub(super) const INTERFACE: &str = "java/security/PrivilegedAction";
pub(super) const RUN: &str = "()Ljava/lang/Object;";
const FACTORY: &str = "java/lang/invoke/InnerClassLambdaMetafactory";
pub(super) const ROUTE: [(&str, &str, &str, u16); 4] = [
    (FACTORY, "generateInnerClass", "()Ljava/lang/Class;", 2),
    (FACTORY, "spinInnerClass", "()Ljava/lang/Class;", 2),
    (FACTORY, "buildCallSite", "()Ljava/lang/invoke/CallSite;", 0),
    (
        "java/lang/invoke/LambdaMetafactory",
        "metafactory",
        super::lambdas::BOOTSTRAP,
        9,
    ),
];

pub(super) fn tagged(bytes: &[u8]) -> bool {
    bytes.starts_with(b"SERV")
}

pub(super) fn alias(host: &str, site: u16) -> String {
    format!("{host}{SUFFIX}$$BoomHidden{site:04x}")
}

const CAPTURES: [(&str, &str); 2] = [
    ("arg$1", "Ljava/lang/Class;"),
    ("arg$2", "Ljava/lang/ClassLoader;"),
];
const INIT: &str = "(Ljava/lang/Class;Ljava/lang/ClassLoader;)V";
const LOAD: &str = "(Ljava/lang/Class;Ljava/lang/ClassLoader;)Ljava/util/ServiceLoader;";

pub(super) fn parse(bytes: &[u8]) -> Result<ClassFile> {
    let c = ClassFile::parse(bytes)?;
    let host = c
        .name
        .strip_suffix(SUFFIX)
        .context("Missing service lambda suffix")?;
    ensure!(
        c.major == 65
            && bytes[4..6] == [0, 0]
            && host.is_ascii()
            && !host.contains(['.', '[', ';', '\0'])
            && host.split('/').all(|part| !part.is_empty())
            && c.access == ACCESS
            && c.super_name == "java/lang/Object"
            && c.interface_names == [INTERFACE]
            && c.module.is_none()
            && c.nest_host.is_none()
            && c.nest_members.is_none()
            && !c.inner_class_entry
            && c.enclosing_class.is_none()
            && c.record_components.is_none()
            && c.field_info.len() == 2
            && c.methods.len() == 2,
        "Unexpected service lambda class"
    );
    for (field, (name, ty)) in c.field_info.iter().zip(CAPTURES) {
        ensure!(
            field.name == name
                && field.descriptor == ty
                && field.access == 0x12
                && field.constant_value.is_none(),
            "Invalid service capture"
        );
    }
    let body =
        |i: usize, access: u16, name: &str, descriptor: &str, locals: u16| -> Result<&[u8]> {
            let method = &c.methods[i];
            let code = method
                .code
                .as_ref()
                .context("Missing service method body")?;
            ensure!(
                method.access == access
                    && method.name == name
                    && method.descriptor == descriptor
                    && code.max_stack == 2
                    && code.max_locals == locals
                    && code.handlers.is_empty(),
                "Unexpected service method"
            );
            Ok(&code.bytes)
        };

    // Follow both sets of Fieldrefs independently. The JDK need not intern
    // equal constants at the same index, or use a particular pool layout.
    let init = body(0, 2, "<init>", INIT, 3)?;
    let run = body(1, 1, "run", RUN, 1)?;
    let [
        0x2a,
        0xb7,
        ph,
        pl,
        0x2a,
        0x2b,
        0xb5,
        ah,
        al,
        0x2a,
        0x2c,
        0xb5,
        bh,
        bl,
        0xb1,
    ] = init[..]
    else {
        anyhow::bail!("Unexpected service constructor instructions")
    };
    let [0x2a, 0xb4, xh, xl, 0x2a, 0xb4, yh, yl, 0xb8, lh, ll, 0xb0] = run[..] else {
        anyhow::bail!("Unexpected service action instructions")
    };
    for refs in [[[ah, al], [bh, bl]], [[xh, xl], [yh, yl]]] {
        for (index, (field, ty)) in refs.into_iter().zip(CAPTURES) {
            let (owner, name, desc) = c.field_reference(u16::from_be_bytes(index))?;
            ensure!(
                owner == c.name && name == field && desc == ty,
                "Changed service field reference"
            );
        }
    }
    for (index, target, method, signature) in [
        ([ph, pl], "java/lang/Object", "<init>", "()V"),
        ([lh, ll], "java/util/ServiceLoader", "load", LOAD),
    ] {
        let (owner, name, desc) = c.method_reference(u16::from_be_bytes(index))?;
        ensure!(
            owner == target && name == method && desc == signature,
            "Changed service call target"
        );
    }
    Ok(c)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    pub(in crate::compiler) fn fixture(id: u32) -> Vec<u8> {
        fn words(out: &mut Vec<u8>, values: &[u16]) {
            out.extend(values.iter().flat_map(|x| x.to_be_bytes()));
        }
        let mut b = b"SERV".to_vec();
        b.extend(id.to_le_bytes());
        words(&mut b, &[0xcafe, 0xbabe, 0, 65, 30]);
        for s in [
            "test/Caller$$Lambda",
            "java/lang/Object",
            INTERFACE,
            "java/util/ServiceLoader",
            "arg$1",
            "Ljava/lang/Class;",
            "arg$2",
            "Ljava/lang/ClassLoader;",
            "<init>",
            INIT,
            "()V",
            "run",
            RUN,
            "load",
            LOAD,
            "Code",
        ] {
            b.push(1);
            words(&mut b, &[s.len() as u16]);
            b.extend(s.as_bytes());
        }
        for n in 1..=4 {
            b.push(7);
            words(&mut b, &[n]);
        }
        // The first read and write intentionally use different pool slots.
        for (tag, a, d) in [
            (12, 9, 11),
            (10, 18, 21),
            (12, 5, 6),
            (9, 17, 23),
            (12, 7, 8),
            (9, 17, 25),
            (12, 14, 15),
            (10, 20, 27),
            (9, 17, 23),
        ] {
            b.push(tag);
            words(&mut b, &[a, d]);
        }
        words(
            &mut b,
            &[ACCESS, 17, 18, 1, 19, 2, 0x12, 5, 6, 0, 0x12, 7, 8, 0, 2],
        );
        for (access, name, desc, locals, code) in [
            (
                2,
                9,
                10,
                3,
                &[
                    0x2a, 0xb7, 0, 22, 0x2a, 0x2b, 0xb5, 0, 24, 0x2a, 0x2c, 0xb5, 0, 26, 0xb1,
                ][..],
            ),
            (
                1,
                12,
                13,
                1,
                &[0x2a, 0xb4, 0, 29, 0x2a, 0xb4, 0, 26, 0xb8, 0, 28, 0xb0][..],
            ),
        ] {
            let n = code.len() as u16;
            words(
                &mut b,
                &[access, name, desc, 1, 16, 0, 12 + n, 2, locals, 0, n],
            );
            b.extend(code);
            words(&mut b, &[0, 0]);
        }
        words(&mut b, &[0]);
        b
    }

    #[test]
    fn service_method_references_follow_the_rebound_hidden_owner() -> Result<()> {
        let bytes = fixture(19);
        let mut c = parse(&bytes[8..])?;
        let name = alias("test/Caller", 17);
        c.rebind_hidden_self(&name)?;
        for index in [24, 26, 29] {
            assert_eq!(c.field_reference(index)?.0, name);
        }
        assert_eq!(c.method_reference(28)?.0, "java/util/ServiceLoader");
        Ok(())
    }

    #[test]
    fn service_captures_and_invocations_must_match() {
        let data = fixture(19);
        let raw = &data[8..];
        for (pattern, offset, replace) in [
            (&b"$$Lambda"[..], 2, b'X'),
            (INTERFACE.as_bytes(), 0, b'X'),
            (&b"arg$2"[..], 4, b'1'),
            (&b"load"[..], 0, b'X'),
            (LOAD.as_bytes(), 2, b'X'),
            (&[0x10, 0x30, 0, 17][..], 0, 0),
            (&[0x2c, 0xb5, 0, 26][..], 3, 24),
            (&[0x2a, 0xb4, 0, 29][..], 3, 26),
            (&[0xb8, 0, 28, 0xb0][..], 0, 0xb6),
            (&[0xb8, 0, 28, 0xb0][..], 2, 22),
            (&[0xb8, 0, 28, 0xb0][..], 3, 0xac),
        ] {
            let mut bad = raw.to_vec();
            let p = bad
                .windows(pattern.len())
                .position(|s| s == pattern)
                .unwrap();
            bad[p + offset] = replace;
            assert!(parse(&bad).is_err(), "{pattern:?} offset {offset}");
        }
    }
}
