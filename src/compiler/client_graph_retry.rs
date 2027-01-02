//! Same-launch replay of independently verified dependency waves.
//! The first translation and its graph digest must come from this process.
//! We still recompute the frontier, dispatch, metadata and link for this pass.
use super::*;
use crate::compiler::{client_hidden::Plan, client_species};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Scope {
    inputs: String,
    layout: String,
    first_hidden: usize,
    forms: Vec<FileDigest>,
    species: Vec<(usize, String)>,
}

impl Scope {
    pub(super) fn read(session: &ReplaySession<'_>, inputs: &str, plan: &Plan) -> Result<Self> {
        let catalog = session.catalog();
        let universe = session.universe();
        let slots = plan.forms.len();
        ensure!(
            catalog.nodes.len() == plan.base + slots
                && catalog.methods == plan.end()?
                && universe.arrays.len() >= slots,
            "Invalid retry type range"
        );
        let species = catalog.nodes[plan.base..]
            .iter()
            .enumerate()
            .filter(|(_, node)| node.origin.source_id == client_species::SOURCE)
            .map(|(slot, node)| (slot, node.key.name.clone()))
            .collect::<Vec<_>>();
        ensure!(
            species.iter().map(|(i, name)| (i, name)).eq(plan
                .species
                .entries
                .iter()
                .map(|(i, entry)| (i, &entry.name))),
            "Different bound species in retry catalog"
        );
        // Only hidden definitions and their reserved arrays can grow. Include
        // every ordinary array, nominal method number and field layout. This
        // also pins generated lambdas and their defining loaders.
        let ordinary = catalog.nodes[..plan.base]
            .iter()
            .map(|node| (&node.origin, &node.method_ids))
            .collect::<Vec<_>>();
        let mut hash = std::io::BufWriter::with_capacity(256 * 1024, Sha256::new());
        serde_json::to_writer(
            &mut hash,
            &(
                plan.base,
                plan.first,
                ordinary,
                &session.layouts()[..plan.base],
                &universe.field_ids[..plan.base],
                &universe.arrays[slots..],
                universe.primitive_start(),
            ),
        )?;
        hash.flush()?;
        let layout = format!(
            "{:x}",
            hash.into_inner().map_err(|e| e.into_error())?.finalize()
        );
        Ok(Self {
            inputs: inputs.to_owned(),
            layout,
            first_hidden: plan.base,
            forms: plan.forms.clone(),
            species,
        })
    }

    fn extends(&self, prior: &Self) -> bool {
        self.inputs == prior.inputs
            && self.layout == prior.layout
            && self.first_hidden == prior.first_hidden
            && self.forms.len() > prior.forms.len()
            && self.forms.starts_with(&prior.forms)
            && self
                .species
                .iter()
                .take_while(|(i, _)| *i < prior.forms.len())
                .eq(&prior.species)
    }

    // The JDK itself defines many BoundMethodHandle$Species_* classes.
    // Only names installed in the generated suffix can change resolution.
    // Search the entire current set on each pass, including older names.
    // A full name anywhere in the bytes conservatively rejects the class.
    fn mentions_hidden(&self, data: &[u8]) -> bool {
        const MARKER: &[u8] = b"$$BoomHidden";
        let prefix = client_species::PREFIX.as_bytes();
        data.windows(MARKER.len()).any(|s| s == MARKER)
            || data.windows(b"jdk/proxy".len()).any(|s| s == b"jdk/proxy")
            || (!self.species.is_empty()
                && data.windows(prefix.len()).enumerate().any(|(at, part)| {
                    part == prefix
                        && self
                            .species
                            .iter()
                            .any(|(_, name)| data[at..].starts_with(name.as_bytes()))
                }))
    }
}

pub(super) struct Proof {
    pub scope: Scope,
    pub key: String,
    pub graph: FileDigest,
}

#[derive(Default)]
pub(super) struct Replay {
    waves: BTreeMap<usize, (usize, Wave)>,
    checked: Ids,
    pub methods: usize,
    pub count: usize,
    pub prefixes: usize,
    pub prefix_methods: usize,
}

impl Replay {
    fn index(waves: Vec<Wave>) -> Result<Self> {
        let mut replay = Self::default();
        let mut first = 0;
        for wave in waves {
            let id = wave
                .methods
                .first()
                .context("Empty verified dependency wave")?
                .id;
            let count = wave.objects.len();
            ensure!(
                replay.waves.insert(id, (first, wave)).is_none(),
                "Duplicate dependency wave"
            );
            first += count;
        }
        Ok(replay)
    }

    pub(super) fn checked_classes(&self) -> usize {
        self.checked.len()
    }

    pub(super) fn open(
        previous: Option<&RetryPacks>,
        scope: &Scope,
        identity: &str,
    ) -> Result<Self> {
        if let Some(prior) = previous
            && let Some(proof) = &prior.proof
            && scope.extends(&proof.scope)
        {
            let graph = read_graph(&prior.dir, &proof.graph)?;
            ensure!(
                graph.key == proof.key
                    && graph.ir_identity == identity
                    && !graph.linked
                    && !graph.game_executed,
                "Wrong retry dependency graph"
            );
            return Self::index(graph.waves);
        }
        Ok(Self::default())
    }

    fn matches(wave: &Wave, needed: &Ids, base: usize, first: usize, prior: &RetryPacks) -> bool {
        let end = first + wave.objects.len();
        !needed.is_empty()
            && wave.methods.iter().map(|m| m.id).eq(needed.iter().copied())
            && wave.methods.iter().all(|m| m.class_id < base)
            && prior.packs.get(first..end) == Some(wave.objects.as_slice())
            && prior.volatile.range(first..end).next().is_none()
    }

    // A few hidden methods can follow tens of thousands of ordinary
    // methods. Reuse only complete packs before the first difference. The
    // last pack may have been flushed early at the end of the old wave.
    fn prefix(
        wave: &mut Wave,
        needed: &Ids,
        base: usize,
        first: usize,
        prior: &RetryPacks,
    ) -> Option<()> {
        let common = wave
            .methods
            .iter()
            .zip(needed)
            .take_while(|(m, id)| m.id == **id && m.class_id < base)
            .count();
        let limit = wave.methods[..common].last()?.id;
        let count = wave
            .objects
            .iter()
            .take(wave.objects.len().saturating_sub(1))
            .enumerate()
            .take_while(|(offset, pack)| {
                let index = first + offset;
                pack.members.last().is_some_and(|&id| id <= limit)
                    && prior.packs.get(index) == Some(*pack)
                    && !prior.volatile.contains(&index)
            })
            .count();
        let end = *wave.objects[..count].last()?.members.last()?;
        let stop = wave.methods[..common].partition_point(|m| m.id <= end);
        // Diagnostics belong to the method stream but have no COFF body.
        // Require exact agreement up to the boundary, including their gaps.
        if !wave.methods[..stop]
            .iter()
            .filter(|m| m.diagnostic.is_none())
            .map(|m| m.id)
            .eq(wave.objects[..count]
                .iter()
                .flat_map(|p| p.members.iter().copied()))
        {
            return None;
        }
        wave.methods.truncate(stop);
        wave.objects.truncate(count);
        Some(())
    }

    // Earlier waves may insert, split or move entire packs. The first
    // required method only locates a candidate for the current frontier.
    fn candidate(
        &mut self,
        base: usize,
        prior: Option<&RetryPacks>,
        needed: &Ids,
    ) -> Result<Option<(usize, Wave)>> {
        let Some((first, mut wave)) = needed.first().and_then(|m| self.waves.remove(m)) else {
            return Ok(None);
        };
        let prior = prior.context("Missing translation retry")?;
        if !Self::matches(&wave, needed, base, first, prior)
            && Self::prefix(&mut wave, needed, base, first, prior).is_none()
        {
            return Ok(None);
        }
        Ok(Some((first, wave)))
    }

    // A rejected class may occur again after the fallback translation.
    // Cache only successful checks of the original constant pool.
    fn reusable_source(
        &mut self,
        class: usize,
        mentions_hidden: impl FnOnce() -> Result<bool>,
    ) -> Result<bool> {
        if self.checked.contains(&class) {
            return Ok(true);
        }
        if mentions_hidden()? {
            return Ok(false);
        }
        self.checked.insert(class);
        Ok(true)
    }

    pub(super) fn take(
        &mut self,
        scope: &Scope,
        packs: &Packs<'_>,
        session: &ReplaySession<'_>,
        archives: &ClassArchives,
        needed: &Ids,
    ) -> Result<Option<(usize, Wave)>> {
        let Some((first, wave)) =
            self.candidate(scope.first_hidden, packs.previous.as_ref(), needed)?
        else {
            return Ok(None);
        };
        let catalog = session.catalog();
        for item in &wave.methods {
            let node = &catalog.nodes[item.class_id];
            ensure!(
                node.origin.sha256 == item.class_sha256
                    && node.origin.source_id == item.source_id
                    && node.key.name == item.owner
                    && node.method_ids.binary_search(&item.id).is_ok(),
                "Different dependency source on retry"
            );
            if !self.reusable_source(item.class_id, || {
                if let Some(g) = session.lambdas.generated(item.class_id) {
                    ensure!(g.ir.origin == node.origin, "Different retry lambda origin");
                    Ok(scope.mentions_hidden(&g.raw.pool_bytes))
                } else {
                    ensure!(
                        node.origin.generated.is_none(),
                        "Unexpected generated retry source"
                    );
                    Ok(scope.mentions_hidden(&session.original_bytes(&node.origin, archives)?))
                }
            })? {
                return Ok(None);
            }
        }
        if wave.methods.len() == needed.len() {
            self.count += 1;
            self.methods += wave.methods.len();
        } else {
            self.prefixes += 1;
            self.prefix_methods += wave.methods.len();
        }
        Ok(Some((first, wave)))
    }
}

impl Packs<'_> {
    pub(super) fn restore_wave(
        &mut self,
        from: usize,
        wave: &mut Wave,
        state: &mut LinkInputs,
        refs: &mut Names,
        sites: &mut crate::compiler::client_metadata::Sites,
    ) -> Result<()> {
        ensure!(
            self.pending.is_empty(),
            "Unfinished pack on translation retry"
        );
        let previous = self.previous.as_ref().context("No verified client wave")?;
        ensure!(
            previous.packs.get(from..from + wave.objects.len()) == Some(wave.objects.as_slice()),
            "Changed retry wave"
        );
        for (offset, pack) in wave.objects.iter_mut().enumerate() {
            let obj = self.dir.join(format!("deps-{}.obj", self.next));
            let (bytes, archive) = previous.restore_pair(from + offset, self.dir, self.next)?;
            pack.source_archive = archive;
            refs.extend(state.add(&bytes, &pack.members)?);
            fs::write(
                obj.with_extension("log"),
                "Verified client translation retry hit.\n",
            )?;
            self.reordered += usize::from(from + offset != self.next);
            self.next += 1;
            self.reused += 1;
        }
        for item in &wave.methods {
            if item.diagnostic.is_none() {
                sites.add(item.id, &item.class_sha256, &item.bindings)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope {
            inputs: "pinned-inputs".into(),
            layout: "ordinary layout".into(),
            first_hidden: 20,
            forms: vec![files::digest_bytes(b"form1")],
            species: Vec::new(),
        }
    }

    fn extension() -> Scope {
        let mut next = scope();
        next.forms.push(files::digest_bytes(b"form2"));
        next
    }

    fn method(id: usize) -> Method {
        Method {
            id,
            class_id: 4,
            owner: "p/Original".into(),
            source_id: "game".into(),
            class_sha256: "b".repeat(64),
            name: format!("m{id}"),
            descriptor: "()V".into(),
            code_sha256: Some("a".repeat(64)),
            bindings: vec![],
            diagnostic: None,
        }
    }

    fn wave() -> Wave {
        Wave {
            methods: vec![method(7), method(8)],
            objects: vec![Pack {
                members: Ids::from([7, 8]),
                source_archive: files::digest_bytes(b"archive"),
                assembly: files::digest_bytes(b"assembly"),
                object: files::digest_bytes(b"object"),
            }],
        }
    }

    fn prior(dir: &Path) -> RetryPacks {
        RetryPacks {
            dir: dir.into(),
            assembler: "ml".into(),
            packs: wave().objects,
            volatile: Ids::new(),
            proof: None,
        }
    }

    #[test]
    fn only_appended_hidden_definitions_in_the_same_layout_can_replay() {
        let old = scope();
        let mut next = extension();
        assert!(next.extends(&old));
        assert!(!old.extends(&next));
        assert!(!old.extends(&old));
        next.forms.swap(0, 1);
        assert!(!next.extends(&old));
        next = extension();
        next.layout = "renumbered".into();
        assert!(!next.extends(&old));
        next = extension();
        next.inputs.push('a');
        assert!(!next.extends(&old));
        next = extension();
        next.first_hidden -= 1;
        assert!(!next.extends(&old));
    }

    #[test]
    fn alias_lookups_must_be_retranslated() {
        use crate::compiler::{client_hidden, client_injected};
        let mut current = scope();
        current
            .species
            .push((0, format!("{}LI", client_species::PREFIX)));
        for alias in [
            "jdk/proxy1/$Proxy0".to_string(),
            client_hidden::alias(2),
            format!("{}LI", crate::compiler::client_species::PREFIX),
            client_injected::alias("p/Host", 7),
            crate::compiler::client_service_lambda::alias("p/Host", 8),
        ] {
            assert!(current.mentions_hidden(format!("([L{alias};)V").as_bytes()));
        }
        assert!(!current.mentions_hidden(b"java/lang/invoke/LambdaForm$MH"));
    }

    #[test]
    fn only_installed_species_invalidate_an_ordinary_source() -> Result<()> {
        let prefix = client_species::PREFIX;
        let old = scope();
        let mut next = extension();
        let alias = format!("{prefix}LI");
        let refs = format!("([L{prefix}L;L{prefix}LL;)L{alias};");
        let mut replay = Replay::default();
        assert!(replay.reusable_source(4, || Ok(old.mentions_hidden(refs.as_bytes())))?);
        next.species.push((1, alias.clone()));
        assert!(next.extends(&old));
        for original in ["D", "DL", "I", "IL", "L", "LJ", "LL", "LLLL"] {
            assert!(!next.mentions_hidden(format!("[L{prefix}{original};").as_bytes()));
        }
        // Each replay starts with an empty class-check cache, so a name
        // that just became resolvable must trigger fresh operand checks.
        let mut retry = Replay::default();
        assert!(!retry.reusable_source(4, || Ok(next.mentions_hidden(refs.as_bytes())))?);
        assert_eq!(retry.checked_classes(), 0);
        assert!(next.mentions_hidden(alias.as_bytes()));
        assert!(next.mentions_hidden(format!("{alias}J").as_bytes()));
        Ok(())
    }

    #[test]
    fn species_names_are_pinned_to_their_original_slots_across_retries() {
        let mut prev = scope();
        let mut next = extension();
        let earlier = format!("{}LI", client_species::PREFIX);
        let later = format!("{}IF", client_species::PREFIX);
        prev.species.push((0, earlier.clone()));
        next.species.push((1, later.clone()));
        assert!(!next.extends(&prev));
        next.species.insert(0, (0, earlier.clone()));
        assert!(next.extends(&prev));
        assert!(next.mentions_hidden(earlier.as_bytes()));
        assert!(next.mentions_hidden(later.as_bytes()));
        next.species[0].1.push('L');
        assert!(!next.extends(&prev));
        assert!(!next.extends(&scope()));
    }

    #[test]
    fn retry_requires_the_exact_frontier_and_ordinary_self_contained_packs() {
        let mut prior = prior(Path::new("."));
        let mut row = wave();
        let needed = Ids::from([7, 8]);
        assert!(Replay::matches(&row, &needed, 5, 0, &prior));
        assert!(!Replay::matches(&row, &needed, 4, 0, &prior));
        assert!(!Replay::matches(&row, &needed, 5, 1, &prior));
        assert!(!Replay::matches(&row, &Ids::from([7, 9]), 5, 0, &prior));
        prior.volatile.insert(0);
        assert!(!Replay::matches(&row, &needed, 5, 0, &prior));
        prior.volatile.clear();
        row.methods.reverse();
        assert!(!Replay::matches(&row, &needed, 5, 0, &prior));
        row.methods.reverse();
        row.objects[0].members.remove(&7);
        assert!(!Replay::matches(&row, &needed, 5, 0, &prior));
    }

    #[test]
    fn a_changed_wave_does_not_end_same_launch_replay() -> Result<()> {
        let mut old = prior(Path::new("."));
        // Use distinct method ids and package positions for each wave.
        let make = |id: usize| {
            let mut w = wave();
            w.methods = vec![method(id)];
            w.objects[0].members = Ids::from([id]);
            w
        };
        old.packs = (7..13).flat_map(|id| make(id).objects).collect();
        old.volatile.insert(3);
        let mut waves: Vec<_> = (7..13).map(make).collect();
        waves[1].methods[0].class_id = 20;
        let mut replay = Replay::index(waves)?;
        // Hidden class, different frontier and volatile object each require
        // fresh translation. The next exact frontier can still be restored.
        for (i, id, reuse) in [
            (0, 7, true),
            (1, 8, false),
            (2, 90, false),
            (3, 10, false),
            (4, 11, true),
        ] {
            let hit = replay.candidate(20, Some(&old), &Ids::from([id]))?;
            assert_eq!(hit.is_some(), reuse);
            if let Some((from, row)) = hit {
                assert_eq!(from, i);
                assert_eq!(row.methods[0].id, id);
                assert_eq!(row.objects[0], old.packs[i]);
            }
        }
        // A new frontier didn't consume the previous range. Both out-of-order
        // and shifted ranges can be found exactly once.
        for (id, from) in [(12, 5), (9, 2)] {
            let (source, row) = replay.candidate(20, Some(&old), &Ids::from([id]))?.unwrap();
            assert_eq!(source, from);
            assert_eq!(row.objects[0], old.packs[from]);
        }
        assert!(
            replay
                .candidate(20, Some(&old), &Ids::from([12]))?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn rejected_source_is_not_treated_as_checked_in_a_later_wave() -> Result<()> {
        let mut replay = Replay::default();
        for _ in 0..2 {
            assert!(!replay.reusable_source(4, || Ok(
                scope().mentions_hidden(crate::compiler::client_hidden::alias(2).as_bytes())
            ))?);
        }
        assert!(
            replay
                .reusable_source(5, || anyhow::bail!("changed bytes"))
                .is_err()
        );
        assert_eq!(replay.checked_classes(), 0);
        assert!(replay.reusable_source(6, || Ok(false))?);
        assert!(replay.reusable_source(6, || panic!("already checked"))?);
        assert_eq!(replay.checked_classes(), 1);
        Ok(())
    }

    #[test]
    fn prior_graph_requires_an_in_process_digest_and_matching_identity() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut prior = prior(temp.path());
        let next = extension();
        let graph = Graph {
            key: "first".into(),
            ir_identity: "ir".into(),
            roots: Ids::new(),
            entry_dispatch: Default::default(),
            expansions: vec![],
            initializers: Default::default(),
            lookup: Default::default(),
            waves: vec![wave()],
            unresolved: Names::new(),
            linked: false,
            game_executed: false,
        };
        let digest = write_graph(temp.path(), &graph)?;
        assert_eq!(Replay::open(Some(&prior), &next, "ir")?.waves.len(), 0);
        prior.proof = Some(Proof {
            scope: scope(),
            key: "first".into(),
            graph: digest,
        });
        assert_eq!(Replay::open(Some(&prior), &next, "ir")?.waves.len(), 1);
        assert!(Replay::open(Some(&prior), &next, "another").is_err());
        let path = temp.path().join("dependencies.zip");
        let mut bytes = fs::read(&path)?;
        bytes[0] ^= 1;
        fs::write(path, bytes)?;
        assert!(Replay::open(Some(&prior), &next, "ir").is_err());
        Ok(())
    }

    #[test]
    fn partial_wave_stops_before_hidden_changed_or_volatile_packs() -> Result<()> {
        let make = || {
            let mut methods: Vec<_> = (7..=13).map(method).collect();
            methods[1].diagnostic = Some("withheld".into());
            methods[5].class_id = 20;
            methods[6].class_id = 21;
            let objects = [[7, 9], [10, 11], [12, 13]]
                .map(|ids| {
                    let mut obj = wave().objects.pop().unwrap();
                    obj.members = Ids::from(ids);
                    obj
                })
                .into();
            Wave { methods, objects }
        };
        let mut old = prior(Path::new("."));
        old.packs = make().objects;
        let needed: Ids = (7..=14).collect();
        for (ids, packs, last) in [
            (needed.clone(), 2, 11),
            ((7..=13).collect(), 2, 11),
            (Ids::from([7, 8, 9, 10, 12, 13]), 1, 9),
            ((7..=9).collect(), 1, 9),
        ] {
            let mut replay = Replay::index(vec![make()])?;
            let (offset, row) = replay.candidate(20, Some(&old), &ids)?.unwrap();
            assert_eq!(offset, 0);
            assert_eq!(row.objects, old.packs[..packs]);
            assert!(row.methods.iter().map(|m| m.id).eq(7..=last));
            assert!(row.methods[1].diagnostic.is_some());
        }
        let take = |row: Wave, old: &RetryPacks| -> Result<Option<(usize, Wave)>> {
            Replay::index(vec![row])?.candidate(20, Some(old), &needed)
        };
        let mut early = make();
        early.methods[2].class_id = 20;
        assert!(take(early, &old)?.is_none());
        let mut inconsistent = make();
        inconsistent.methods[1].diagnostic = None;
        assert!(take(inconsistent, &old)?.is_none());
        let mut changed = make();
        changed.objects[0].members.remove(&7);
        assert!(take(changed, &old)?.is_none());
        old.volatile.insert(1);
        assert_eq!(take(make(), &old)?.unwrap().1.objects.len(), 1);
        old.volatile.insert(0);
        assert!(take(make(), &old)?.is_none());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn growing_frontier_recompiles_the_open_tail_and_merges_actual_imports() -> Result<()> {
        use super::super::tests::pack_input;
        let a = tempfile::tempdir()?;
        let b = tempfile::tempdir()?;
        let mut first = Packs::new(a.path(), 1, None)?;
        let mut old = Wave::default();
        for id in [7, 8, 9] {
            old.methods.push(method(id));
            first.submit(
                pack_input(id),
                &mut old,
                &mut LinkInputs::default(),
                &mut Names::new(),
            )?;
        }
        let prior = first.snapshot(vec![serde_json::from_slice(&serde_json::to_vec(&old)?)?]);
        let mut replay = Replay::index(vec![old])?;
        let needed = Ids::from([7, 8, 9, 10]);
        let (from, mut wave) = replay.candidate(20, Some(&prior), &needed)?.unwrap();
        assert_eq!(wave.objects.len(), 2);
        let mut packs = Packs::new(b.path(), 2, Some(prior))?;
        let mut state = LinkInputs::default();
        let mut refs = Names::new();
        packs.restore_wave(
            from,
            &mut wave,
            &mut state,
            &mut refs,
            &mut Default::default(),
        )?;
        let mut tail = pack_input(9);
        tail.body.push_str(&pack_input(10).body);
        tail.members.insert(10);
        wave.methods.extend([method(9), method(10)]);
        packs.submit(tail, &mut wave, &mut state, &mut refs)?;
        packs.flush(&mut wave, &mut state, &mut refs)?;
        assert_eq!((packs.reused, packs.next), (2, 3));
        assert!(wave.methods.iter().map(|m| m.id).eq(needed.iter().copied()));
        assert_eq!(wave.objects[2].members, Ids::from([9, 10]));
        for (i, p) in wave.objects.iter().enumerate() {
            verify_source(b.path(), i, p)?;
        }
        assert!(
            needed
                .iter()
                .all(|id| state.defines(&format!("boom_m{id}_body")))
        );
        assert_eq!(
            refs,
            needed
                .iter()
                .map(|id| format!("boom_m{}", id + 100))
                .collect()
        );
        Ok(())
    }

    #[test]
    fn indexed_replay_never_guesses_an_empty_or_duplicate_wave() {
        assert!(Replay::index(vec![Wave::default()]).is_err());
        assert!(Replay::index(vec![wave(), wave()]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn shifted_wave_validates_old_bytes_before_publishing_new_indices() -> Result<()> {
        use crate::compiler::client_metadata::Sites;
        for corrupt in [None, Some("obj"), Some("zip")] {
            let old = tempfile::tempdir()?;
            let new = tempfile::tempdir()?;
            let mut first = Packs::new(old.path(), 1, None)?;
            let mut row = Wave {
                methods: vec![method(7)],
                ..Default::default()
            };
            first.submit(
                super::super::tests::pack_input(7),
                &mut row,
                &mut LinkInputs::default(),
                &mut Names::new(),
            )?;
            let prior = first.snapshot(vec![serde_json::from_slice(&serde_json::to_vec(&row)?)?]);
            if let Some(ext) = corrupt {
                let f = old.path().join(format!("deps-0.{ext}"));
                let mut bytes = fs::read(&f)?;
                bytes[0] ^= 1;
                fs::write(&f, bytes)?;
            }
            let mut packs = Packs::new(new.path(), 1, Some(prior))?;
            let mut state = LinkInputs::default();
            let mut refs = Names::new();
            packs.submit(
                super::super::tests::pack_input(1),
                &mut Wave::default(),
                &mut state,
                &mut refs,
            )?;
            let result =
                packs.restore_wave(0, &mut row, &mut state, &mut refs, &mut Sites::default());
            if corrupt.is_some() {
                assert!(result.is_err() && !state.defines("boom_m7_body"));
                assert_eq!((packs.next, packs.reused, packs.reordered), (1, 0, 0));
                assert_eq!(refs, Names::from(["boom_m101".into()]));
            } else {
                result?;
                verify_source(new.path(), 1, &row.objects[0])?;
                assert_eq!((packs.next, packs.reused, packs.reordered), (2, 1, 1));
                assert_eq!(refs, Names::from(["boom_m101".into(), "boom_m107".into()]));
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn restored_coff_rebuilds_the_frontier_and_rejects_changed_files() -> Result<()> {
        use crate::compiler::client_metadata::Sites;
        for corrupt in [None, Some("obj"), Some("zip")] {
            let origin = tempfile::tempdir()?;
            let dest = tempfile::tempdir()?;
            let mut first = Packs::new(origin.path(), 1, None)?;
            let mut row = Wave {
                methods: vec![method(7)],
                ..Wave::default()
            };
            let mut refs = Names::new();
            first.submit(
                super::super::tests::pack_input(7),
                &mut row,
                &mut LinkInputs::default(),
                &mut refs,
            )?;
            let old = first.snapshot(vec![serde_json::from_slice(&serde_json::to_vec(&row)?)?]);
            if let Some(ext) = corrupt {
                let file = origin.path().join(format!("deps-0.{ext}"));
                let mut bytes = fs::read(&file)?;
                bytes[0] ^= 1;
                fs::write(file, bytes)?;
            }
            let mut retry = Packs::new(dest.path(), 1, Some(old))?;
            let mut state = LinkInputs::default();
            let mut next = Names::new();
            let result =
                retry.restore_wave(0, &mut row, &mut state, &mut next, &mut Sites::default());
            if corrupt.is_some() {
                assert!(result.is_err() && next.is_empty() && state.defined.is_empty());
                assert_eq!(retry.next, 0);
            } else {
                result?;
                assert_eq!(refs, next);
                assert_eq!(next, Names::from(["boom_m107".into()]));
                assert!(state.defines("boom_m7_body"));
                assert_eq!((retry.next, retry.reused), (1, 1));
                verify_source(dest.path(), 0, &row.objects[0])?;
            }
        }
        Ok(())
    }
}
