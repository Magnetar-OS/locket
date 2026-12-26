//! Reconciling two copies of the same vault.
//!
//! The XChaCha20 nonce choice was made so a vault could ride a file
//! synchroniser between machines, and a file synchroniser's failure mode is a
//! fork: both sides edited since the last sync, and one copy — usually named
//! something like `default.sync-conflict-…​.vault` — holds edits the other
//! does not. This module folds the two back into one without losing either
//! side's work.
//!
//! # Rules
//!
//! Everything is matched by id and decided by timestamp; nothing depends on
//! which copy the person happened to open first, so merging A into B and B
//! into A produce the same set of items.
//!
//! - **Items live on both sides**: the newer `modified` wins. If their
//!   contents actually differ, the loser is kept as a revision in the
//!   winner's history — the merge never silently discards an edit, it files
//!   it. Two edits in the same second are a tie the clocks cannot arbitrate:
//!   an arbitrary but fixed comparison of the two copies decides, the same
//!   one wherever the merge runs, so both machines keep the same winner. The
//!   loser still lands in history.
//! - **Live here, trashed there**: whichever event is newer wins. A deletion
//!   after the last edit propagates; an edit after the deletion resurrects.
//! - **Only on one side**: kept — as live or as trashed, wherever it was.
//! - **Collections**: matched by id; the newer side names them; collections
//!   only in the incoming copy are created. An item that moved collections
//!   follows its winning side's placement.
//! - **Settings** stay as the receiving vault has them: they carry no
//!   timestamp to arbitrate with, and a merge should never quietly change a
//!   retention window.
//!
//! Attachments ride with their item: the winning side's attachment list is
//! kept whole. History snapshots never carry attachments (see
//! [`crate::model::Revision`]), so an attachment added on the losing side of
//! a conflicted edit is the one thing a merge can drop — the report counts
//! that case so the UI can say so instead of leaving it to be noticed.

use uuid::Uuid;

use crate::model::{Item, Revision, TrashedItem, VaultData, now};

/// What a merge did, in numbers the UI can print.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MergeReport {
    /// Items that existed only in the incoming copy.
    pub added: usize,
    /// Items where the incoming copy's edit won; the local state went into
    /// the winner's history.
    pub updated: usize,
    /// Items the incoming copy had deleted more recently than we edited.
    pub trashed: usize,
    /// Items we held in the trash that the incoming copy edited after the
    /// deletion — brought back.
    pub restored: usize,
    /// Collections created because only the incoming copy had them.
    pub collections_added: usize,
    /// Conflicted edits where the losing side carried attachments the winner
    /// does not have; those attachments are gone, and the UI should say so.
    pub attachments_dropped: usize,
    /// Collections the incoming copy had renamed or re-aliased more recently.
    pub collections_updated: usize,
    /// Items whose losing side — its state, or revisions only it had recorded
    /// — was filed into the winner's history. This is the only trace of a
    /// merge in which our edit won every conflict, and it is a change to the
    /// vault like any other: it has to be saved.
    pub filed: usize,
    /// Trash entries taken from the incoming copy: items only its trash held,
    /// and later deletion times for items both sides had trashed.
    pub trash_updated: usize,
}

impl MergeReport {
    /// Whether the merge changed anything at all.
    pub fn changed(&self) -> bool {
        *self != Self::default()
    }

    /// Whether the merge left the vault different from how it was. Attachments
    /// that were dropped are worth telling somebody about and are not that.
    pub(crate) fn wrote(&self) -> bool {
        Self {
            attachments_dropped: 0,
            ..*self
        }
        .changed()
    }
}

impl std::fmt::Display for MergeReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} added, {} updated, {} deleted, {} restored, {} collections added, \
             {} collections updated, {} filed in history, {} trash entries updated",
            self.added,
            self.updated,
            self.trashed,
            self.restored,
            self.collections_added,
            self.collections_updated,
            self.filed,
            self.trash_updated
        )?;
        if self.attachments_dropped > 0 {
            write!(f, ", {} attachments dropped", self.attachments_dropped)?;
        }
        Ok(())
    }
}

/// Fold `other` into `data`. See the module docs for the rules.
pub fn merge(data: &mut VaultData, other: VaultData) -> MergeReport {
    let mut report = MergeReport::default();

    // Collections first, so every incoming item has somewhere to land.
    for c in &other.collections {
        match data.collection_mut(c.id) {
            Some(ours) => {
                if (c.modified, &c.label, &c.alias) > (ours.modified, &ours.label, &ours.alias) {
                    ours.label = c.label.clone();
                    ours.alias = c.alias.clone();
                    ours.modified = c.modified;
                    report.collections_updated += 1;
                }
            }
            None => {
                let mut created = c.clone();
                created.items = Vec::new();
                data.collections.push(created);
                report.collections_added += 1;
            }
        }
    }

    for (collection, theirs) in other
        .collections
        .iter()
        .flat_map(|c| c.items.iter().map(move |i| (c.id, i)))
    {
        merge_live_item(data, collection, theirs, &mut report);
    }

    for t in other.trash {
        merge_trashed_item(data, t, &mut report);
    }

    report
}

fn merge_live_item(
    data: &mut VaultData,
    their_collection: Uuid,
    theirs: &Item,
    report: &mut MergeReport,
) {
    // Live on both sides?
    if let Some((ours_collection, ours)) = data.find_item(theirs.id) {
        let ours_collection = ours_collection.id;
        if is_newer(theirs, ours) {
            // Their edit is newer: replace ours, filing our state in their
            // history, and follow their collection placement.
            let ours = data
                .remove_item(theirs.id)
                .expect("item was just found live");
            let mut winner = theirs.clone();
            absorb_loser(&mut winner, &ours, report);
            let target = resolve_collection(data, their_collection);
            data.collection_mut(target)
                .expect("collection resolved to an existing one")
                .items
                .push(winner);
            report.updated += 1;
        } else {
            // Ours is newer: keep ours, file theirs.
            let id = theirs.id;
            if let Some(ours) = data
                .collection_mut(ours_collection)
                .and_then(|c| c.items.iter_mut().find(|i| i.id == id))
            {
                absorb_loser(ours, theirs, report);
            }
        }
        return;
    }

    // Live there, trashed here?
    if let Some(deleted) = data.trashed(theirs.id).map(|t| t.deleted) {
        if theirs.modified > deleted {
            // Edited after we deleted it: the edit wins, and the copy we
            // deleted is filed like any other losing side.
            let ours = data
                .purge_item(theirs.id)
                .expect("item was just found in the trash");
            let mut winner = theirs.clone();
            absorb_loser(&mut winner, &ours, report);
            let target = resolve_collection(data, their_collection);
            data.collection_mut(target)
                .expect("collection resolved to an existing one")
                .items
                .push(winner);
            report.restored += 1;
        } else if let Some(entry) = data.trash.iter_mut().find(|e| e.item.id == theirs.id) {
            // Our deletion is newer: it stays in the trash — holding their
            // copy if they edited it after we last did.
            keep_newer(&mut entry.item, theirs, report);
        }
        return;
    }

    // Only on their side: bring it in where they had it.
    let target = resolve_collection(data, their_collection);
    data.collection_mut(target)
        .expect("collection resolved to an existing one")
        .items
        .push(theirs.clone());
    report.added += 1;
}

fn merge_trashed_item(data: &mut VaultData, t: TrashedItem, report: &mut MergeReport) {
    // Trashed there, live here?
    if data.find_item(t.item.id).is_some() {
        let ours_modified = data
            .find_item(t.item.id)
            .map(|(_, i)| i.modified)
            .expect("item was just found live");
        if t.deleted >= ours_modified {
            // Deleted after our last edit: the deletion propagates, and the
            // trash keeps whichever copy was edited last — theirs, when they
            // edited before deleting.
            data.trash_item(t.item.id);
            if let Some(entry) = data.trash.iter_mut().find(|e| e.item.id == t.item.id) {
                entry.deleted = t.deleted;
                keep_newer(&mut entry.item, &t.item, report);
            }
            report.trashed += 1;
        }
        // Otherwise our edit is newer than their deletion: stays live.
        return;
    }

    match data.trash.iter_mut().find(|e| e.item.id == t.item.id) {
        // Trashed on both sides: keep one, under the newer deletion time so
        // the retention window counts from the later of the two deletes.
        Some(ours) => {
            if t.deleted > ours.deleted {
                ours.deleted = t.deleted;
                report.trash_updated += 1;
            }
            keep_newer(&mut ours.item, &t.item, report);
        }
        // Only their trash has it: carry it over, retention and all.
        None => {
            data.trash.push(t);
            report.trash_updated += 1;
        }
    }
}

/// Whether `a` is the edit that wins over `b`. See the module docs for ties.
fn is_newer(a: &Item, b: &Item) -> bool {
    if a.modified != b.modified {
        return a.modified > b.modified;
    }
    // History is left out: it is merged, whichever side wins.
    let content = |item: &Item| {
        let mut bare = item.snapshot();
        bare.attachments = item.attachments.clone();
        serde_json::to_vec(&bare).ok()
    };
    content(a) > content(b)
}

/// Leave the more recently edited of two copies of a trashed item in its trash
/// entry, with the other filed into its history. A deletion decides whether
/// the item is gone, not which edit a restore brings back.
fn keep_newer(kept: &mut Item, other: &Item, report: &mut MergeReport) {
    if is_newer(other, kept) {
        let older = std::mem::replace(kept, other.clone());
        absorb_loser(kept, &older, report);
    } else {
        absorb_loser(kept, other, report);
    }
}

/// File the losing side of a conflicted edit into the winner's history.
fn absorb_loser(winner: &mut Item, loser: &Item, report: &mut MergeReport) {
    // Checked before the content comparison: attachments are not content, so
    // two sides that each only attached a file do not "differ", and the
    // loser's file would otherwise go without being counted.
    if loser
        .attachments
        .iter()
        .any(|a| winner.attachment(a.id).is_none())
    {
        report.attachments_dropped += 1;
    }
    // Everything the loser could still restore is filed: the revisions it
    // recorded on its side of the fork, and its current state when that
    // differs. What the winner's history already holds is skipped —
    // typically because this same copy was merged before, and filing it
    // again would only push real revisions out of the bounded history.
    let held = |history: &[Revision], item: &Item| {
        history
            .iter()
            .any(|r| !Item::content_differs(&r.item, item))
    };
    let mut filed = false;
    for revision in &loser.history {
        if !held(&winner.history, &revision.item) {
            winner.history.push(revision.clone());
            filed = true;
        }
    }
    if filed {
        // Newest last, as everywhere else: the two sides' revisions
        // interleave by when each state was replaced.
        winner.history.sort_by_key(|r| r.saved);
    }
    if Item::content_differs(winner, loser) {
        let snapshot = loser.snapshot();
        if !held(&winner.history, &snapshot) {
            winner.history.push(Revision {
                saved: now(),
                item: snapshot,
            });
            filed = true;
        }
    }
    if filed {
        winner.trim_history();
        report.filed += 1;
    }
}

/// The collection an incoming item should land in: where the winning side had
/// it if that collection exists here, the default collection otherwise.
fn resolve_collection(data: &mut VaultData, wanted: Uuid) -> Uuid {
    if data.collection(wanted).is_some() {
        wanted
    } else {
        data.default_collection_mut().id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Collection, ItemKind, VaultSettings};

    fn vault_with(label: &str, secret: &str) -> (VaultData, Uuid) {
        let mut data = VaultData::default();
        let item = Item::new(ItemKind::Login, label).with_secret(secret);
        let id = item.id;
        data.default_collection_mut().items.push(item);
        (data, id)
    }

    /// Two forks of one vault: cloning is what a file synchroniser does.
    fn fork(data: &VaultData) -> VaultData {
        data.clone()
    }

    #[test]
    fn an_item_only_on_one_side_is_kept() {
        let (mut a, _) = vault_with("Shared", "s");
        let mut b = fork(&a);

        let only_b = Item::new(ItemKind::Note, "Only in B").with_secret("b");
        let only_b_id = only_b.id;
        b.default_collection_mut().items.push(only_b);

        let report = merge(&mut a, b);
        assert_eq!(report.added, 1);
        assert!(a.find_item(only_b_id).is_some());
        assert_eq!(a.item_count(), 2);
    }

    #[test]
    fn the_newer_edit_wins_and_the_loser_lands_in_history() {
        let (base, id) = vault_with("Login", "original");
        let mut a = fork(&base);
        let mut b = fork(&base);

        // A edits first, B edits later: B's secret must win in either
        // direction of merge, with the other state kept as a revision.
        {
            let item = a
                .collection_mut(a.collections[0].id)
                .unwrap()
                .items
                .first_mut()
                .unwrap();
            item.secret = "from A".into();
            item.modified = 1_000;
        }
        {
            let item = b
                .collection_mut(b.collections[0].id)
                .unwrap()
                .items
                .first_mut()
                .unwrap();
            item.secret = "from B".into();
            item.modified = 2_000;
        }

        let mut a_into_b = fork(&b);
        merge(&mut a_into_b, fork(&a));
        let mut b_into_a = fork(&a);
        let report = merge(&mut b_into_a, fork(&b));

        for merged in [&a_into_b, &b_into_a] {
            let (_, item) = merged.find_item(id).expect("item survived the merge");
            assert_eq!(item.secret.expose(), "from B", "the newer edit lost");
            assert_eq!(item.history.len(), 1, "the losing edit was not filed");
            assert_eq!(item.history[0].item.secret.expose(), "from A");
        }
        assert_eq!(report.updated, 1);
    }

    #[test]
    fn merge_is_symmetric_in_what_survives() {
        let (base, _) = vault_with("Login", "original");
        let mut a = fork(&base);
        let mut b = fork(&base);

        let a_only = Item::new(ItemKind::Note, "A note").with_secret("a");
        a.default_collection_mut().items.push(a_only);
        let b_only = Item::new(ItemKind::Note, "B note").with_secret("b");
        b.default_collection_mut().items.push(b_only);

        let mut ab = fork(&a);
        merge(&mut ab, fork(&b));
        let mut ba = fork(&b);
        merge(&mut ba, fork(&a));

        let mut ab_ids: Vec<Uuid> = ab.all_items().map(|(_, i)| i.id).collect();
        let mut ba_ids: Vec<Uuid> = ba.all_items().map(|(_, i)| i.id).collect();
        ab_ids.sort();
        ba_ids.sort();
        assert_eq!(
            ab_ids, ba_ids,
            "merge produced different item sets by direction"
        );
    }

    #[test]
    fn a_deletion_newer_than_the_last_edit_propagates() {
        let (base, id) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);

        // Pin A's edit clock well in the past, then delete on B "later".
        a.collections[0].items[0].modified = 1_000;
        b.collections[0].items[0].modified = 1_000;
        b.trash_item(id);
        b.trash[0].deleted = 2_000;

        let report = merge(&mut a, b);
        assert_eq!(report.trashed, 1);
        assert!(
            a.find_item(id).is_none(),
            "deleted item still live after merge"
        );
        assert!(
            a.trashed(id).is_some(),
            "deletion did not land in the trash"
        );
    }

    #[test]
    fn an_edit_newer_than_the_deletion_resurrects() {
        let (base, id) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);

        a.trash_item(id);
        a.trash[0].deleted = 1_000;
        {
            let item = &mut b.collections[0].items[0];
            item.secret = "edited after the delete".into();
            item.modified = 2_000;
        }

        let report = merge(&mut a, b);
        assert_eq!(report.restored, 1);
        let (_, item) = a.find_item(id).expect("edited item was not resurrected");
        assert_eq!(item.secret.expose(), "edited after the delete");
        assert!(a.trashed(id).is_none(), "restored item still in the trash");
    }

    /// A deletion that wins still has to keep the newest *content*: one side
    /// may have edited the item before the other side deleted it. The trash
    /// used to hold whichever copy the receiving vault had, so a restore
    /// brought back a stale version and the edit was silently gone.
    #[test]
    fn a_winning_deletion_keeps_the_newest_edit_in_the_trash() {
        // B edits, then deletes; A only has the older state. And the mirror:
        // A deletes after editing, B edited later than A's edit but before
        // A's deletion.
        let scenarios = [
            (("old", 1_000, None), ("newer", 1_500, Some(2_000))),
            (("old", 1_000, Some(2_000)), ("newer", 1_500, None)),
        ];
        for (a_side, b_side) in scenarios {
            let (base, id) = vault_with("Login", "original");
            let side = |(secret, modified, deleted): (&str, u64, Option<u64>)| {
                let mut data = fork(&base);
                let item = &mut data.collections[0].items[0];
                item.secret = secret.into();
                item.modified = modified;
                if let Some(at) = deleted {
                    data.trash_item(id);
                    data.trash[0].deleted = at;
                }
                data
            };
            let (a, b) = (side(a_side), side(b_side));

            for (mut into, other) in [(fork(&a), fork(&b)), (fork(&b), fork(&a))] {
                merge(&mut into, other);
                assert!(into.find_item(id).is_none(), "the deletion did not win");
                let trashed = &into.trashed(id).expect("item not in the trash").item;
                assert_eq!(
                    trashed.secret.expose(),
                    "newer",
                    "the trash kept the stale copy"
                );
                assert!(
                    trashed
                        .history
                        .iter()
                        .any(|r| r.item.secret.expose() == "old"),
                    "the older copy was not filed"
                );
            }
        }
    }

    #[test]
    fn trashed_on_both_sides_keeps_one_under_the_newer_deletion() {
        let (base, id) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);

        a.trash_item(id);
        a.trash[0].deleted = 1_000;
        b.trash_item(id);
        b.trash[0].deleted = 2_000;

        merge(&mut a, b);
        assert_eq!(a.trash.len(), 1, "both trash entries were kept");
        assert_eq!(a.trash[0].deleted, 2_000, "the newer deletion time lost");
    }

    #[test]
    fn a_collection_only_on_one_side_arrives_with_its_items() {
        let (base, _) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);

        let mut work = Collection::new("Work").with_alias("work");
        let moved = Item::new(ItemKind::Login, "Work login").with_secret("w");
        let moved_id = moved.id;
        work.items.push(moved);
        let work_id = work.id;
        b.collections.push(work);

        let report = merge(&mut a, b);
        assert_eq!(report.collections_added, 1);
        let (c, _) = a.find_item(moved_id).expect("item in the new collection");
        assert_eq!(c.id, work_id, "item did not land in its own collection");
        assert_eq!(c.label, "Work");
    }

    #[test]
    fn an_item_moved_between_collections_follows_the_newer_side() {
        let (base, id) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);
        a.collections[0].items[0].modified = 1_000;

        // B moves the item to a new collection and edits it later.
        let mut item = b.collections[0].items.remove(0);
        item.modified = 2_000;
        let mut work = Collection::new("Work");
        let work_id = work.id;
        work.items.push(item);
        b.collections.push(work);

        merge(&mut a, b);
        let (c, _) = a.find_item(id).expect("moved item survived");
        assert_eq!(c.id, work_id, "the winning side's placement was ignored");
    }

    #[test]
    fn identical_forks_merge_to_a_no_op() {
        let (a, _) = vault_with("Login", "s");
        let mut merged = fork(&a);
        let report = merge(&mut merged, fork(&a));
        assert!(
            !report.changed(),
            "identical copies reported changes: {report}"
        );
        assert_eq!(merged.item_count(), 1);
        assert!(merged.all_items().all(|(_, i)| i.history.is_empty()));
    }

    // The callers save only when the report says something changed, so a
    // merge that alters the vault without counting it is a merge that is
    // thrown away — and reported as "the copies are identical".
    #[test]
    fn a_losing_incoming_edit_counts_as_a_change() {
        let (base, id) = vault_with("Login", "original");
        let mut a = fork(&base);
        let mut b = fork(&base);
        {
            let item = &mut a.collections[0].items[0];
            item.secret = "from A".into();
            item.modified = 2_000;
        }
        {
            let item = &mut b.collections[0].items[0];
            item.secret = "from B".into();
            item.modified = 1_000;
        }

        let report = merge(&mut a, b);
        let (_, item) = a.find_item(id).unwrap();
        assert_eq!(item.secret.expose(), "from A");
        assert_eq!(item.history.len(), 1, "the losing edit was not filed");
        assert!(
            report.changed(),
            "a revision was filed but the report says nothing changed: {report}"
        );
        assert_eq!(report.filed, 1);
        assert!(
            report.to_string().contains("1 filed in history"),
            "{report}"
        );
    }

    #[test]
    fn a_collection_renamed_on_the_incoming_side_counts_as_a_change() {
        let (base, _) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);
        a.collections[0].modified = 1_000;
        b.collections[0].label = "Personal".into();
        b.collections[0].modified = 2_000;

        let report = merge(&mut a, b);
        assert_eq!(a.collections[0].label, "Personal");
        assert!(
            report.changed(),
            "a collection was renamed but the report says nothing changed: {report}"
        );
        assert_eq!(report.collections_updated, 1);
    }

    #[test]
    fn trash_taken_from_the_incoming_copy_counts_as_a_change() {
        let (base, id) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);

        // Only B's trash holds this one.
        let gone = Item::new(ItemKind::Note, "Deleted on B");
        let gone_id = gone.id;
        b.default_collection_mut().items.push(gone);
        b.trash_item(gone_id);

        let report = merge(&mut a, fork(&b));
        assert!(a.trashed(gone_id).is_some());
        assert!(
            report.changed(),
            "a trash entry arrived but the report says nothing changed: {report}"
        );
        assert_eq!(report.trash_updated, 1);

        // Trashed on both sides, later on B.
        let redate = |data: &mut VaultData, at| {
            data.trash_item(id);
            data.trash
                .iter_mut()
                .filter(|t| t.item.id == id)
                .for_each(|t| t.deleted = at);
        };
        redate(&mut a, 1_000);
        redate(&mut b, 2_000);
        let report = merge(&mut a, b);
        assert_eq!(a.trashed(id).unwrap().deleted, 2_000);
        assert!(
            report.changed(),
            "a deletion time moved but the report says nothing changed: {report}"
        );
        assert_eq!(report.trash_updated, 1);
    }

    /// Adding an attachment is not an edit of the item's content, so two
    /// sides that each attached a file differ in nothing `content_differs`
    /// looks at. The winner's list is still kept whole, which drops the
    /// loser's file — and that has to be counted whichever side wins.
    #[test]
    fn attachments_that_alone_differ_are_counted_when_dropped() {
        let (base, id) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);
        {
            let item = &mut a.collections[0].items[0];
            item.add_attachment("codes.txt", "text/plain", b"12345".to_vec())
                .unwrap();
            item.modified = 1_000;
        }
        {
            let item = &mut b.collections[0].items[0];
            item.add_attachment("backup.pdf", "application/pdf", b"%PDF".to_vec())
                .unwrap();
            item.modified = 2_000;
        }

        for (mut into, other) in [(fork(&a), fork(&b)), (fork(&b), fork(&a))] {
            let report = merge(&mut into, other);
            let (_, item) = into.find_item(id).unwrap();
            let names: Vec<&str> = item.attachments.iter().map(|a| a.name.as_str()).collect();
            assert_eq!(
                names,
                ["backup.pdf"],
                "the winner's list was not kept whole"
            );
            assert_eq!(
                report.attachments_dropped, 1,
                "codes.txt vanished without being counted"
            );
            assert!(report.changed());
        }
    }

    /// The GUI offers a `.sync-conflict` sibling again on every unlock until
    /// it is deleted, so merging the same stale copy twice is the normal
    /// case. Each merge used to file the same losing state again, until the
    /// copies had pushed every real revision out of the bounded history.
    #[test]
    fn merging_the_same_fork_twice_files_the_loser_once() {
        let (base, id) = vault_with("Login", "original");
        let mut a = fork(&base);
        let mut b = fork(&base);
        {
            let item = &mut a.collections[0].items[0];
            item.secret = "from A".into();
            item.modified = 2_000;
        }
        {
            let item = &mut b.collections[0].items[0];
            item.secret = "from B".into();
            item.modified = 1_000;
        }

        merge(&mut a, fork(&b));
        let again = merge(&mut a, fork(&b));
        let (_, item) = a.find_item(id).unwrap();
        assert_eq!(
            item.history.len(),
            1,
            "the same losing state was filed twice"
        );
        assert!(
            !again.changed(),
            "a repeated merge reported changes: {again}"
        );
    }

    /// Only the loser's current state used to be filed: revisions it had
    /// recorded on its own side of the fork were dropped with it.
    #[test]
    fn revisions_only_the_losing_side_held_survive() {
        let (base, id) = vault_with("Login", "original");
        let mut a = fork(&base);
        let mut b = fork(&base);
        {
            let item = &mut a.collections[0].items[0];
            item.record_revision();
            item.secret = "a1".into();
            item.record_revision();
            item.secret = "a2".into();
            item.modified = 1_000;
        }
        {
            let item = &mut b.collections[0].items[0];
            item.secret = "b1".into();
            item.modified = 2_000;
        }

        for (mut into, other) in [(fork(&a), fork(&b)), (fork(&b), fork(&a))] {
            merge(&mut into, other);
            let (_, item) = into.find_item(id).unwrap();
            assert_eq!(item.secret.expose(), "b1");
            let kept: Vec<&str> = item
                .history
                .iter()
                .map(|r| r.item.secret.expose())
                .collect();
            for lost in ["original", "a1", "a2"] {
                assert!(kept.contains(&lost), "{lost} is gone: {kept:?}");
            }
        }
    }

    #[test]
    fn settings_are_not_changed_by_a_merge() {
        let (mut a, _) = vault_with("Login", "s");
        a.settings.trash_retention_days = Some(7);
        let mut b = fork(&a);
        b.settings = VaultSettings {
            trash_retention_days: None,
        };

        merge(&mut a, b);
        assert_eq!(a.settings.trash_retention_days, Some(7));
    }

    #[test]
    fn a_losing_side_with_attachments_is_counted_as_dropped() {
        let (base, id) = vault_with("Login", "s");
        let mut a = fork(&base);
        let mut b = fork(&base);

        {
            let item = &mut a.collections[0].items[0];
            item.secret = "a's edit".into();
            item.add_attachment("codes.txt", "text/plain", b"12345".to_vec())
                .unwrap();
            item.modified = 1_000;
        }
        {
            let item = &mut b.collections[0].items[0];
            item.secret = "b's later edit".into();
            item.modified = 2_000;
        }

        let report = merge(&mut a, b);
        assert_eq!(report.updated, 1);
        assert_eq!(
            report.attachments_dropped, 1,
            "an attachment vanished without being counted"
        );
        let (_, item) = a.find_item(id).unwrap();
        assert!(
            item.attachments.is_empty(),
            "history snapshots must not carry attachments"
        );
    }
}
