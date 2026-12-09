#![forbid(unsafe_code)]

// Fixed, synthetic state at the final authorization and send decisions. Token
// recognition and the authenticated connection are provided by the fixture.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Query {
    Settings,
    Models(u8),
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Scope {
    epoch: u8,
    target: u8,
    grant: u8,
    query: Query,
}

#[derive(Clone, Copy)]
struct Cursor {
    scope: Scope,
    visible_rev: u64,
    after: u8,
    deadline_ms: u64,
}

#[derive(Debug, Eq, PartialEq)]
enum Rejection {
    Forbidden,
    CursorStale,
}

struct Projection {
    scope: Scope,
    allowed: bool,
    grant_deadline_ms: u64,
    visible_rev: u64,
    visible: [u8; 3],
    hidden: u8,
}

impl Projection {
    fn open(&self, now_ms: u64, after: u8) -> Cursor {
        Cursor {
            scope: self.scope,
            visible_rev: self.visible_rev,
            after,
            deadline_ms: (now_ms + 30_000).min(self.grant_deadline_ms),
        }
    }

    fn resume(
        &self,
        scope: Scope,
        cursor: Option<Cursor>,
        now_ms: u64,
    ) -> Result<Cursor, Rejection> {
        let Some(cursor) = cursor else {
            return Err(Rejection::Forbidden);
        };
        if !self.allowed
            || scope != self.scope
            || cursor.scope != scope
            || now_ms >= self.grant_deadline_ms
        {
            return Err(Rejection::Forbidden);
        }
        if now_ms >= cursor.deadline_ms || cursor.visible_rev != self.visible_rev {
            return Err(Rejection::CursorStale);
        }
        Ok(cursor)
    }

    fn page_after(&self, cursor: Cursor, limit: usize) -> (Vec<u8>, Option<Cursor>) {
        let mut following = self
            .visible
            .into_iter()
            .filter(|&stable_id| stable_id > cursor.after);
        let items: Vec<_> = following.by_ref().take(limit).collect();
        let next = following.next().map(|_| Cursor {
            after: *items.last().unwrap(),
            ..cursor
        });
        (items, next)
    }

    fn update_row(&mut self, id: u8, replacement: u8) {
        if let Some(row) = self.visible.iter_mut().find(|row| **row == id) {
            *row = replacement;
            self.visible.sort_unstable();
            self.visible_rev += 1;
        } else if self.hidden == id {
            self.hidden = replacement;
        }
    }
}

const SCOPE: Scope = Scope {
    epoch: 1,
    target: 2,
    grant: 3,
    query: Query::Models(4),
};

fn projection() -> Projection {
    Projection {
        scope: SCOPE,
        allowed: true,
        grant_deadline_ms: 40_000,
        visible_rev: 1,
        visible: [1, 4, 9],
        hidden: 8,
    }
}

#[test]
fn wrong_scope_unknown_cursor_and_revoked_view_do_not_reveal_staleness() {
    let mut host = projection();
    let cursor = host.open(0, 1);
    host.update_row(4, 5);

    for scope in [
        Scope { epoch: 5, ..SCOPE },
        Scope { target: 5, ..SCOPE },
        Scope { grant: 5, ..SCOPE },
        Scope {
            query: Query::Settings,
            ..SCOPE
        },
        Scope {
            query: Query::Models(5),
            ..SCOPE
        },
    ] {
        // The other authorized query accepts its own cursors, but rejects this
        // cursor before examining its visible generation.
        host.scope = scope;
        assert_eq!(
            host.resume(scope, Some(cursor), 1).err(),
            Some(Rejection::Forbidden)
        );
    }
    host.scope = SCOPE;
    assert_eq!(
        host.resume(SCOPE, None, 1).err(),
        Some(Rejection::Forbidden)
    );
    assert_eq!(
        host.resume(SCOPE, Some(cursor), 1).err(),
        Some(Rejection::CursorStale)
    );
    host.allowed = false;
    assert_eq!(
        host.resume(SCOPE, Some(cursor), 1).err(),
        Some(Rejection::Forbidden)
    );
}

#[test]
fn hidden_changes_preserve_pages_and_visible_changes_discard_prepared_page() {
    let mut host = projection();
    let cursor = host.open(0, 1);
    let (before, _) = host.page_after(host.resume(SCOPE, Some(cursor), 1).unwrap(), 2);
    host.update_row(8, 7);
    let (after, next) = host.page_after(host.resume(SCOPE, Some(cursor), 2).unwrap(), 2);
    assert_eq!(before, [4, 9]);
    assert_eq!(after, before);
    assert!(next.is_none());

    host.update_row(4, 6);
    assert_eq!(
        host.resume(SCOPE, Some(cursor), 3).err(),
        Some(Rejection::CursorStale)
    );
}

#[test]
fn continuation_advances_without_extending_initial_deadline() {
    let mut host = projection();
    let first_cursor = host.open(0, 0);
    let (first, next) = host.page_after(first_cursor, 1);
    assert_eq!(first, [1]);
    let middle_cursor = next.unwrap();
    let (middle, next) =
        host.page_after(host.resume(SCOPE, Some(middle_cursor), 29_999).unwrap(), 1);
    assert_eq!(middle, [4]);
    let last_cursor = next.unwrap();
    assert_eq!(last_cursor.deadline_ms, first_cursor.deadline_ms);
    assert_eq!(
        host.resume(SCOPE, Some(last_cursor), 30_000).err(),
        Some(Rejection::CursorStale)
    );

    host.grant_deadline_ms = 10_000;
    let short = host.open(0, 1);
    assert_eq!(short.deadline_ms, 10_000);
    assert_eq!(
        host.resume(SCOPE, Some(short), 10_000).err(),
        Some(Rejection::Forbidden)
    );
}
