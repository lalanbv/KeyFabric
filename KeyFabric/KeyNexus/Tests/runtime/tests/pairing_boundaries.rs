#![forbid(unsafe_code)]

// B-side independent boundary cases for registration, pairing and binding.
//
// Expectations are derived only from the written text, never from another
// fixture: Docs/27 §1 「登记、配对和绑定的决定点」, Docs/04 §1, §3 宿主本地动作
// (`ApproveGrant` / `RemoveGrant`) and §7, and Contracts/0/pairing.md
// 「关联与操作顺序」 and 「拒绝与分帧」. Each test names
// its source. Where the text fixes an outcome but not a wire code, the test
// asserts only the outcome the text guarantees (for example "not bound and
// closed") and the comment marks the open point.
//
// This is a deterministic model with synthetic IDs and a synthetic clock. It
// does not exercise a transport, TLS or the platform.

const CONFIRM_WINDOW_MS: u64 = 60_000; // 04 §1: 不超过 60 秒的本地确认窗口
const PRE_BIND_CAP: usize = 4; // 04 §7: 最多 4 条握手或待 BindTarget
const BOUND_CAP: usize = 12; // 04 §7: 12 条已绑定
const GRANTS_PER_SLOT: usize = 8; // 04 §7: 每 slot 最多 8 个有效 grant
const GRANTS_PER_INSTANCE: usize = 128; // 04 §7
const USED_CAP: usize = 2048; // 04 §7: 提议和 leaf 的已用记录每 epoch 各 2048
const SLOTS: usize = 2;
const INSTANCE: u32 = 0x4b46;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Target {
    instance: u32,
    epoch: u32,
    profile: u8,
    slot: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Offer {
    id: u32,
    leaf: u32,
    instance: u32,
    epoch: u32,
}

/// What the user confirms at import: the capabilities beyond `inspect`, and
/// whether the binding was confirmed (pairing.md 4: `write` / `get_key` need it).
#[derive(Clone, Copy, Debug, Default)]
struct Ask {
    write: bool,
    get_key: bool,
    binding_confirmed: bool,
}

/// One local confirmation. `id` is the exact confirmation identity the trusted
/// host hands out at import (27 §1: 按精确确认身份取消; 迟到的批准或取消只作用于原确认).
/// Re-importing the same offer later yields a new identity.
#[derive(Clone, Copy, Debug)]
struct Pending {
    id: u32,
    offer: Offer,
    ask: Ask,
    seen_rev: u64,
    deadline: u64,
}

#[derive(Clone, Copy, Debug)]
struct Grant {
    id: u32,
    target: Target,
    leaf: u32,
    deadline: u64,
    revoked: bool,
    /// Its expiry has been settled on the slot, see [`Host::settle`].
    settled: bool,
}

/// A key read whose one-time approval is consumed, not yet handed to the
/// transport (04 §4: 交给 TLS 前须再次……复核).
#[derive(Clone, Copy, Debug)]
struct Read {
    slot: u8,
    generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Material {
    offer: u32,
    grant: u32,
    target: Target,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    /// Local approval refusals (ApproveGrant is a trusted local interface).
    ControlUnavailable,
    NoMatchingConfirmation,
    /// Import while a live confirmation holds the slot: local `BUSY`.
    ConfirmationPending,
    ConfirmationExpired,
    OrganizationForbids,
    PairDisabled,
    CapabilityNotAllowed,
    BindingUnconfirmed,
    RevisionChanged,
    AlreadyUsed,
    UsedRecordsFull,
    GrantCapacityFull,
    MaterialUnavailable,
    /// Offer does not match the current instance and epoch.
    WrongEpoch,
    NotRetrievable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reply {
    Bound,
    Ok,
    /// FORBIDDEN; for a binding attempt the connection is then closed.
    Forbidden,
    /// BUSY; for a binding attempt the connection is then closed.
    Busy,
    /// Closed without a reply.
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnState {
    PreBind,
    Bound(u32),
    Closed,
}

#[derive(Clone, Copy, Debug)]
struct Conn {
    leaf: u32,
    epoch: u32,
    state: ConnState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Method {
    BindTarget,
    GetSlot,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RegistrationFile {
    epoch: u32,
}

struct Host {
    epoch: u32,
    now: u64,
    listener_ready: bool,
    control_open: bool,
    discoverable_public: [bool; SLOTS],
    pair_enabled: [bool; SLOTS],
    write_allowed: [bool; SLOTS],
    get_key_allowed: [bool; SLOTS],
    organization_allows: [bool; SLOTS],
    /// The temporary external-write gate, separate from the organization switch.
    external_write: [bool; SLOTS],
    /// The unconsumed key-read approval, by its exact identity.
    read_approval: [Option<u32>; SLOTS],
    /// Internal generation that invalidates consumed reads (27 §1 组织禁止). `None` once a ban
    /// found no next one: the slot takes no external key reads any more.
    read_generation: [Option<u64>; SLOTS],
    next_read: u32,
    /// Whether the approval material can be prepared right now.
    material_ready: bool,
    slot_rev: [u64; SLOTS],
    registration: Option<RegistrationFile>,
    pending: [Option<Pending>; SLOTS],
    grants: Vec<Grant>,
    materials: Vec<Material>,
    used_offers: Vec<u32>,
    used_leaves: Vec<u32>,
    next_grant: u32,
    next_confirmation: u32,
    conns: Vec<Conn>,
}

fn target(epoch: u32, slot: u8) -> Target {
    Target {
        instance: INSTANCE,
        epoch,
        profile: 1,
        slot,
    }
}

impl Host {
    fn new() -> Self {
        Self {
            epoch: 7,
            now: 1_000_000,
            listener_ready: true,
            control_open: true,
            discoverable_public: [true, false],
            pair_enabled: [true; SLOTS],
            write_allowed: [true; SLOTS],
            get_key_allowed: [true; SLOTS],
            organization_allows: [true; SLOTS],
            external_write: [false; SLOTS],
            read_approval: [None; SLOTS],
            read_generation: [Some(0); SLOTS],
            next_read: 1,
            material_ready: true,
            slot_rev: [3; SLOTS],
            registration: None,
            pending: [None; SLOTS],
            grants: Vec::new(),
            materials: Vec::new(),
            used_offers: Vec::new(),
            used_leaves: Vec::new(),
            next_grant: 1,
            next_confirmation: 1,
            conns: Vec::new(),
        }
    }

    fn offer(&self, id: u32) -> Offer {
        Offer {
            id,
            leaf: 0x1000 + id,
            instance: INSTANCE,
            epoch: self.epoch,
        }
    }

    fn advance(&mut self, ms: u64) {
        self.now += ms;
    }

    fn valid(&self, g: &Grant) -> bool {
        !g.revoked && self.now < g.deadline && g.target.epoch == self.epoch
    }

    fn valid_grants_on(&self, slot: u8) -> usize {
        self.grants
            .iter()
            .filter(|g| g.target.slot == slot && self.valid(g))
            .count()
    }

    /// 04 §3: 一次时钟采样发现的到期项在同一临界区结算，有状态变化时只递增一次.
    /// Every decision on a slot samples the clock once and settles first. The
    /// grants of this slot found expired by that sample advance `rev` once
    /// together, and the changed `rev` retires the slot's confirmation.
    fn settle(&mut self, slot: u8) {
        let (now, t, s) = (self.now, target(self.epoch, slot), usize::from(slot));
        let mut changed = false;
        for g in &mut self.grants {
            if g.target == t && !g.revoked && !g.settled && now >= g.deadline {
                g.settled = true;
                changed = true;
            }
        }
        if changed {
            self.slot_rev[s] += 1;
            self.pending[s] = None;
        }
    }

    fn ready(&self) -> bool {
        self.control_open && self.listener_ready
    }

    // --- registration (27 §1 发布或撤下登记; 04 §1 登记) ---

    fn publish(&mut self) -> bool {
        let any = self.discoverable_public.iter().any(|&d| d);
        if self.ready() && any {
            self.registration = Some(RegistrationFile { epoch: self.epoch });
            true
        } else {
            false
        }
    }

    /// Stops control: the authoritative gate closes first, then the task
    /// removes the registration only if it can confirm the file is its own.
    fn stop_control(&mut self) {
        self.control_open = false;
        self.listener_ready = false;
        self.pending.fill(None);
        if self.registration == Some(RegistrationFile { epoch: self.epoch }) {
            self.registration = None;
        }
    }

    // --- confirmation and approval (27 §1 确认和批准; pairing.md 2–3) ---

    /// Imports an `inspect`-only offer; see [`Host::import_asking`].
    fn import_offer(&mut self, slot: u8, offer: Offer) -> Result<u32, Refusal> {
        self.import_asking(slot, offer, Ask::default())
    }

    /// Imports an offer and returns the new confirmation's exact identity.
    fn import_asking(&mut self, slot: u8, offer: Offer, ask: Ask) -> Result<u32, Refusal> {
        if !self.ready() {
            return Err(Refusal::ControlUnavailable);
        }
        if offer.instance != INSTANCE || offer.epoch != self.epoch {
            return Err(Refusal::WrongEpoch);
        }
        let s = usize::from(slot);
        self.settle(slot);
        if let Some(p) = self.pending[s] {
            if self.now < p.deadline && p.seen_rev == self.slot_rev[s] {
                return Err(Refusal::ConfirmationPending);
            }
        }
        let id = self.next_confirmation;
        self.next_confirmation += 1;
        self.pending[s] = Some(Pending {
            id,
            offer,
            ask,
            seen_rev: self.slot_rev[s],
            deadline: self.now + CONFIRM_WINDOW_MS,
        });
        Ok(id)
    }

    /// The trusted host cancels the confirmation it names exactly
    /// (27 §1; pairing.md 2: 用户可显式取消当前确认再导入). A late cancel
    /// for a confirmation that is already gone touches nothing.
    fn cancel(&mut self, slot: u8, confirmation: u32) -> Result<(), Refusal> {
        let s = usize::from(slot);
        match self.pending[s] {
            Some(p) if p.id == confirmation => {
                self.pending[s] = None;
                Ok(())
            }
            _ => Err(Refusal::NoMatchingConfirmation),
        }
    }

    /// Both halves of an approval: the precheck, then the final commit.
    fn approve(&mut self, slot: u8, confirmation: u32, ttl_ms: u64) -> Result<u32, Refusal> {
        self.review(slot, confirmation)?;
        self.commit(slot, confirmation, ttl_ms)
    }

    /// 27 §1 批准被拒 / 04 §3 `ApproveGrant`. Runs at the precheck and again
    /// inside the commit. A confirmation that is not the current one touches
    /// nothing. For the current one, a lasting refusal retires it; a refusal
    /// only for capacity or material keeps it with its original deadline.
    fn review(&mut self, slot: u8, confirmation: u32) -> Result<Pending, Refusal> {
        if !self.ready() {
            return Err(Refusal::ControlUnavailable);
        }
        let s = usize::from(slot);
        let p = match self.pending[s] {
            Some(p) if p.id == confirmation => p,
            _ => return Err(Refusal::NoMatchingConfirmation),
        };
        // An expiry on this slot changes the `rev` the user saw, so `p` is
        // then refused below for its revision (pairing.md 同槽授权满额).
        self.settle(slot);
        if let Some(refusal) = self.lasting_refusal(s, &p) {
            self.pending[s] = None;
            return Err(refusal);
        }
        if self.used_offers.len() >= USED_CAP || self.used_leaves.len() >= USED_CAP {
            return Err(Refusal::UsedRecordsFull);
        }
        let instance_valid = self.grants.iter().filter(|g| self.valid(g)).count();
        if self.valid_grants_on(slot) >= GRANTS_PER_SLOT || instance_valid >= GRANTS_PER_INSTANCE {
            return Err(Refusal::GrantCapacityFull);
        }
        if !self.material_ready {
            return Err(Refusal::MaterialUnavailable);
        }
        Ok(p)
    }

    /// Refusals that retrying the same confirmation cannot cure.
    fn lasting_refusal(&self, s: usize, p: &Pending) -> Option<Refusal> {
        // Exact synthetic clock: now >= deadline rejects (27 §2).
        if self.now >= p.deadline {
            return Some(Refusal::ConfirmationExpired);
        }
        if p.seen_rev != self.slot_rev[s] {
            return Some(Refusal::RevisionChanged);
        }
        if !self.organization_allows[s] {
            return Some(Refusal::OrganizationForbids);
        }
        if !self.pair_enabled[s] {
            return Some(Refusal::PairDisabled);
        }
        if (p.ask.write && !self.write_allowed[s]) || (p.ask.get_key && !self.get_key_allowed[s]) {
            return Some(Refusal::CapabilityNotAllowed);
        }
        if (p.ask.write || p.ask.get_key) && !p.ask.binding_confirmed {
            return Some(Refusal::BindingUnconfirmed);
        }
        if self.used_offers.contains(&p.offer.id) || self.used_leaves.contains(&p.offer.leaf) {
            return Some(Refusal::AlreadyUsed);
        }
        None
    }

    fn commit(&mut self, slot: u8, confirmation: u32, ttl_ms: u64) -> Result<u32, Refusal> {
        let p = self.review(slot, confirmation)?;
        let s = usize::from(slot);
        // One commit: grant, original material and used records together.
        let id = self.next_grant;
        self.next_grant += 1;
        let t = target(self.epoch, slot);
        self.grants.push(Grant {
            id,
            target: t,
            leaf: p.offer.leaf,
            deadline: self.now + ttl_ms,
            revoked: false,
            settled: false,
        });
        self.materials.push(Material {
            offer: p.offer.id,
            grant: id,
            target: t,
        });
        self.used_offers.push(p.offer.id);
        self.used_leaves.push(p.offer.leaf);
        self.pending[s] = None;
        // 04 §3 / pairing.md 3: 批准成功……并递增一次 rev。
        self.slot_rev[s] += 1;
        Ok(id)
    }

    /// Re-fetch of the original approval after an interrupted trusted delivery
    /// (27 §1 批准结果重取). Never creates a grant or records.
    fn refetch(&self, offer: Offer, slot: u8) -> Result<Material, Refusal> {
        if !self.ready() || offer.instance != INSTANCE || offer.epoch != self.epoch {
            return Err(Refusal::NotRetrievable);
        }
        let m = self
            .materials
            .iter()
            .find(|m| m.offer == offer.id)
            .ok_or(Refusal::NotRetrievable)?;
        let g = self
            .grants
            .iter()
            .find(|g| g.id == m.grant)
            .ok_or(Refusal::NotRetrievable)?;
        if !self.valid(g) || g.leaf != offer.leaf || g.target != target(self.epoch, slot) {
            return Err(Refusal::NotRetrievable);
        }
        Ok(*m)
    }

    /// The organization switch for this slot (04 §3 and 27 §1 组织禁止).
    /// Forbidding retires the confirmation, the read approval and any consumed
    /// read, and closes the temporary write gate. Only an open gate that closes
    /// advances `rev`, and only a ban that was not in force advances the read
    /// generation, which never wraps. Allowing again restores nothing.
    fn set_organization_allows(&mut self, slot: u8, allows: bool) {
        let s = usize::from(slot);
        let newly_banned = self.organization_allows[s] && !allows;
        self.organization_allows[s] = allows;
        if newly_banned {
            self.read_generation[s] = self.read_generation[s].and_then(|now| now.checked_add(1));
        }
        if !allows {
            self.pending[s] = None;
            self.read_approval[s] = None;
            if self.external_write[s] {
                self.external_write[s] = false;
                self.slot_rev[s] += 1;
            }
        }
    }

    /// `AllowExternal` (04 §3): needs the organization's permission; only an
    /// actual change of the gate advances `rev`.
    fn allow_external(&mut self, slot: u8) -> bool {
        let s = usize::from(slot);
        if !self.ready() || !self.organization_allows[s] || !self.write_allowed[s] {
            return false;
        }
        if !self.external_write[s] {
            self.external_write[s] = true;
            self.slot_rev[s] += 1;
            self.pending[s] = None;
        }
        true
    }

    /// The trusted host approves one key read. Grant, revisions and the time
    /// limit of 04 §4 are not modelled; only the switch's effect is. Refused
    /// while the organization forbids it and once the generation is exhausted.
    fn approve_read(&mut self, slot: u8) -> Option<u32> {
        let s = usize::from(slot);
        if !self.organization_allows[s] {
            return None;
        }
        self.read_generation[s]?;
        let id = self.next_read;
        self.next_read += 1;
        self.read_approval[s] = Some(id);
        Some(id)
    }

    /// Consumes exactly the named approval.
    fn consume_read(&mut self, slot: u8, approval: u32) -> Option<Read> {
        let s = usize::from(slot);
        if !self.organization_allows[s] || self.read_approval[s] != Some(approval) {
            return None;
        }
        let generation = self.read_generation[s]?;
        self.read_approval[s] = None;
        Some(Read { slot, generation })
    }

    /// The last check before the response goes to the transport.
    fn may_send(&self, read: Read) -> bool {
        let s = usize::from(read.slot);
        self.organization_allows[s] && self.read_generation[s] == Some(read.generation)
    }

    /// Everything a refused approval must leave alone (04 §3: 拒绝本身不发布
    /// grant、批准材料或已用记录，不推进 `rev`).
    fn published(&self) -> (usize, usize, usize, usize, [u64; SLOTS]) {
        (
            self.grants.len(),
            self.materials.len(),
            self.used_offers.len(),
            self.used_leaves.len(),
            self.slot_rev,
        )
    }

    /// `RemoveGrant(expectedGrantId)` on `slot` (04 §3; 27 §1 撤权). Only a
    /// grant of this slot that is still in force is actually removed; then
    /// `rev` advances once and the slot's pending confirmation is cleared.
    /// Otherwise `rev` and the confirmation stay as they are. It needs no
    /// clock, so it settles nothing; a settled grant is already gone.
    fn remove_grant(&mut self, slot: u8, expected_grant: u32) -> bool {
        let (epoch, s) = (self.epoch, usize::from(slot));
        let Some(g) = self.grants.iter_mut().find(|g| {
            g.id == expected_grant && g.target == target(epoch, slot) && !g.revoked && !g.settled
        }) else {
            return false;
        };
        g.revoked = true;
        self.slot_rev[s] += 1;
        self.pending[s] = None;
        true
    }

    /// Removes a grant through its own slot; the grant must be in force.
    fn revoke(&mut self, grant: u32) {
        let slot = self.grant(grant).target.slot;
        assert!(self.remove_grant(slot, grant), "grant {grant} in force");
    }

    fn grant(&self, id: u32) -> Grant {
        *self
            .grants
            .iter()
            .find(|g| g.id == id)
            .expect("grant exists")
    }

    // --- connections and binding (27 §1 认证与绑定 / 已绑定请求; 04 §7) ---

    fn pre_bind(&self) -> usize {
        self.conns
            .iter()
            .filter(|c| c.state == ConnState::PreBind)
            .count()
    }

    fn bound(&self) -> usize {
        self.conns
            .iter()
            .filter(|c| matches!(c.state, ConnState::Bound(_)))
            .count()
    }

    fn connect(&mut self, leaf: u32) -> Option<usize> {
        if !self.ready() || self.pre_bind() >= PRE_BIND_CAP {
            return None; // 04 §7: 握手满载可直接关闭
        }
        self.conns.push(Conn {
            leaf,
            epoch: self.epoch,
            state: ConnState::PreBind,
        });
        Some(self.conns.len() - 1)
    }

    fn close(&mut self, c: usize) {
        self.conns[c].state = ConnState::Closed;
    }

    fn first_request(&mut self, c: usize, method: Method, t: Target, grant: u32) -> Reply {
        if self.conns[c].state != ConnState::PreBind {
            return Reply::Closed;
        }
        if !self.ready() {
            self.close(c);
            return Reply::Closed;
        }
        if method != Method::BindTarget {
            // pairing.md 4: 认证成功后的首帧为 BindTarget. The code for a
            // different first frame is not written; the connection must not
            // bind, so this model closes it without a reply.
            self.close(c);
            return Reply::Closed;
        }
        let conn = self.conns[c];
        let authorized = self.grants.iter().find(|g| g.id == grant).is_some_and(|g| {
            self.valid(g) && g.target == t && g.leaf == conn.leaf && conn.epoch == self.epoch
        });
        if !authorized || t.instance != INSTANCE || t.epoch != self.epoch {
            self.close(c);
            return Reply::Forbidden;
        }
        let grant_bound = self
            .conns
            .iter()
            .any(|x| x.state == ConnState::Bound(grant));
        if grant_bound || self.bound() >= BOUND_CAP {
            // Pool full: BUSY then close (04 §7, pairing.md). A second
            // connection for an already bound grant is modelled the same way;
            // the text fixes "at most one" but not the code.
            self.close(c);
            return Reply::Busy;
        }
        self.conns[c].state = ConnState::Bound(grant);
        Reply::Bound
    }

    fn request(&mut self, c: usize, t: Target) -> Reply {
        if !self.ready() {
            self.close(c);
            return Reply::Closed;
        }
        let ConnState::Bound(grant) = self.conns[c].state else {
            return Reply::Closed;
        };
        let g = self.grant(grant);
        if self.valid(&g) && g.target == t && g.leaf == self.conns[c].leaf {
            Reply::Ok
        } else {
            Reply::Forbidden
        }
    }

    /// New control epoch after a controlled stop: external grants do not
    /// survive, used records restart with the epoch.
    fn new_epoch(&mut self) {
        assert!(!self.control_open);
        assert!(
            self.conns
                .iter()
                .all(|conn| conn.state == ConnState::Closed)
        );
        self.epoch += 1;
        self.grants.clear();
        self.materials.clear();
        self.used_offers.clear();
        self.used_leaves.clear();
        self.pending = [None; SLOTS];
        self.listener_ready = true;
        self.control_open = true;
    }
}

/// Imports and approves `id` on `slot`, returning the grant.
fn pair(h: &mut Host, slot: u8, id: u32, ttl_ms: u64) -> u32 {
    let offer = h.offer(id);
    let confirmation = h.import_offer(slot, offer).expect("import");
    h.approve(slot, confirmation, ttl_ms).expect("approve")
}

fn bind(h: &mut Host, slot: u8, grant: u32) -> (usize, Reply) {
    let leaf = h.grant(grant).leaf;
    let c = h.connect(leaf).expect("pre-bind slot free");
    let t = target(h.epoch, slot);
    let reply = h.first_request(c, Method::BindTarget, t, grant);
    (c, reply)
}

const HOUR: u64 = 3_600_000;

// 27 §1 发布或撤下登记; 04 §1 登记: publish only with a ready listener and at
// least one discoverable public slot.
#[test]
fn registration_needs_ready_listener_and_a_discoverable_public_slot() {
    let mut h = Host::new();
    h.listener_ready = false;
    assert!(!h.publish());
    h.listener_ready = true;
    h.discoverable_public = [false; SLOTS];
    assert!(!h.publish());
    h.discoverable_public = [false, true];
    assert!(h.publish());
    assert_eq!(h.registration, Some(RegistrationFile { epoch: h.epoch }));
}

// 27 §1: 停止或撤下先改变宿主权威门控，旧任务仅可清理确认仍属自己的文件。残留文件只作为发现候选。
#[test]
fn stopping_closes_the_gate_first_and_leaves_foreign_files() {
    let mut h = Host::new();
    assert!(h.publish());
    h.stop_control();
    assert!(!h.control_open);
    assert_eq!(h.registration, None);
    assert!(!h.publish(), "a stopped control must not republish");

    // A residue from another run is not ours to remove.
    let mut h = Host::new();
    h.registration = Some(RegistrationFile { epoch: h.epoch - 1 });
    h.stop_control();
    assert_eq!(
        h.registration,
        Some(RegistrationFile { epoch: h.epoch - 1 })
    );
}

#[test]
fn stopping_refuses_new_pairing_and_retrieval() {
    let mut host = Host::new();
    let original = host.offer(1);
    pair(&mut host, 0, original.id, HOUR);
    let pending = host.offer(2);
    let confirmation = host.import_offer(0, pending).unwrap();
    let new_offer = host.offer(3);

    host.stop_control();

    assert!(host.approve(0, confirmation, HOUR).is_err());
    assert!(host.import_offer(1, new_offer).is_err());
    assert!(host.refetch(original, 0).is_err());
    assert!(host.pending.iter().all(Option::is_none));
    assert_eq!(host.grants.len(), 1);
    assert_eq!(host.used_offers, [original.id]);
}

#[test]
fn stopping_closes_a_prebound_attempt_and_refuses_new_requests() {
    let mut host = Host::new();
    let original = pair(&mut host, 0, 1, HOUR);
    let pending = pair(&mut host, 0, 2, HOUR);
    let (bound, reply) = bind(&mut host, 0, original);
    assert_eq!(reply, Reply::Bound);
    let preparing = host.connect(host.grant(pending).leaf).unwrap();
    let current_target = target(host.epoch, 0);

    host.stop_control();

    assert_ne!(host.request(bound, current_target), Reply::Ok);
    assert_ne!(
        host.first_request(preparing, Method::BindTarget, current_target, pending),
        Reply::Bound
    );
    assert_eq!(host.pre_bind(), 0);
    assert_eq!(host.bound(), 0);
    assert_eq!(host.conns[preparing].state, ConnState::Closed);
    assert!(host.connect(host.grant(pending).leaf).is_none());
    host.new_epoch();
    assert_eq!(
        host.first_request(preparing, Method::BindTarget, current_target, pending),
        Reply::Closed
    );
}

// pairing.md 2: 宿主只给匹配现行实例和 epoch 的提议建立确认。
#[test]
fn offers_for_another_epoch_or_instance_get_no_confirmation() {
    let mut h = Host::new();
    let mut old = h.offer(1);
    old.epoch -= 1;
    assert_eq!(h.import_offer(0, old), Err(Refusal::WrongEpoch));
    let mut other = h.offer(2);
    other.instance ^= 1;
    assert_eq!(h.import_offer(0, other), Err(Refusal::WrongEpoch));
    assert!(h.pending.iter().all(Option::is_none));
}

#[test]
fn one_pending_confirmation_per_slot() {
    let mut h = Host::new();
    let (a, b, c) = (h.offer(1), h.offer(2), h.offer(3));
    let first = h.import_offer(0, a).unwrap();
    assert_eq!(h.import_offer(0, b), Err(Refusal::ConfirmationPending));
    let other = h.import_offer(1, c).expect("other slot is independent");
    assert_eq!(
        h.approve(0, other, HOUR),
        Err(Refusal::NoMatchingConfirmation),
        "a confirmation is bound to its slot"
    );
    h.approve(0, first, HOUR)
        .expect("the pending offer is still approvable");
    h.import_offer(0, b).expect("slot free after approval");
}

// 27 §1 最多 60 秒 + 27 §2 精确合成时钟 now >= deadline 拒绝; 过期及失效确认清退。
#[test]
fn confirmation_window_ends_at_sixty_seconds() {
    let mut early = Host::new();
    let c = early.import_offer(0, early.offer(1)).unwrap();
    early.advance(CONFIRM_WINDOW_MS - 1);
    early
        .approve(0, c, HOUR)
        .expect("one millisecond before the end");

    let mut h = Host::new();
    let c = h.import_offer(0, h.offer(1)).unwrap();
    h.advance(CONFIRM_WINDOW_MS);
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::ConfirmationExpired));
    assert!(h.pending[0].is_none(), "expired confirmation is cleared");
    assert!(h.grants.is_empty() && h.used_offers.is_empty());
    let b = h.offer(2);
    h.import_offer(0, b).expect("a new confirmation may start");
}

// 27 §1: 复核原提议、对端、所见版本……; pairing.md 3: 当时可见的 rev。
#[test]
fn approval_rechecks_the_revision_the_user_saw() {
    let mut h = Host::new();
    let a = h.offer(1);
    let c = h.import_offer(0, a).unwrap();
    h.slot_rev[0] += 1;
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::RevisionChanged));
    assert!(h.grants.is_empty() && h.materials.is_empty() && h.used_offers.is_empty());
    assert!(h.pending[0].is_none());
    pair(&mut h, 0, 2, HOUR);
}

// 27 §1: 消费本地确认并同时写入 grant、原材料与已用记录。
#[test]
fn approval_commits_grant_material_and_used_records_together() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    assert_eq!(h.grants.len(), 1);
    assert_eq!(
        h.materials,
        vec![Material {
            offer: 1,
            grant: g,
            target: target(h.epoch, 0)
        }]
    );
    assert_eq!((h.used_offers.len(), h.used_leaves.len()), (1, 1));
    assert!(h.pending[0].is_none(), "the local confirmation is consumed");
}

// 04 §3 / pairing.md 3: 批准成功……并递增一次 rev; 27 §1: 失败释放预约。
#[test]
fn only_a_successful_approval_advances_the_slot_rev_once() {
    let mut h = Host::new();
    let start = h.slot_rev;
    pair(&mut h, 0, 1, HOUR);
    assert_eq!(h.slot_rev, [start[0] + 1, start[1]], "once, this slot only");

    // Refused approvals leave rev alone.
    let before = h.slot_rev;
    h.pair_enabled[0] = false;
    let c = h.import_offer(0, h.offer(2)).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::PairDisabled));
    assert_eq!(h.slot_rev, before, "pair off");
    h.pair_enabled[0] = true;
    let c = h.import_offer(0, h.offer(1)).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::AlreadyUsed));
    assert_eq!(h.slot_rev, before, "already used");
    let c = h.import_offer(0, h.offer(3)).unwrap();
    assert_eq!(
        h.approve(0, c + 1, HOUR),
        Err(Refusal::NoMatchingConfirmation)
    );
    assert_eq!(h.slot_rev, before, "no matching confirmation");
    h.advance(CONFIRM_WINDOW_MS);
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::ConfirmationExpired));
    assert_eq!(h.slot_rev, before, "expired");
}

// 04 §3 RemoveGrant / 27 §1 撤权: 实际移除匹配 grant 时推进一次 rev 并清退该 slot 的待确认;
// 找不到匹配授权时保持当前版本 (和待确认)。
#[test]
fn remove_grant_advances_rev_and_clears_the_confirmation_only_when_it_matches() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let other = pair(&mut h, 1, 2, HOUR);
    let on_0 = h.import_offer(0, h.offer(3)).unwrap();
    let on_1 = h.import_offer(1, h.offer(4)).unwrap();
    let before = h.slot_rev;

    for (name, slot, grant) in [
        ("grant of another slot", 1, g),
        ("unknown grant", 0, 999),
        ("other slot's grant named on this slot", 0, other),
    ] {
        assert!(!h.remove_grant(slot, grant), "{name}");
        assert_eq!(h.slot_rev, before, "{name}: rev kept");
        assert!(
            h.pending[0].is_some() && h.pending[1].is_some(),
            "{name}: confirmations kept"
        );
    }

    assert!(h.remove_grant(0, g));
    assert_eq!(
        h.slot_rev,
        [before[0] + 1, before[1]],
        "once, this slot only"
    );
    assert!(
        h.pending[0].is_none(),
        "this slot's confirmation is cleared"
    );
    assert_eq!(
        h.pending[1].map(|p| p.id),
        Some(on_1),
        "other slot untouched"
    );
    assert!(!h.valid(&h.grant(g)) && h.valid(&h.grant(other)));

    let after = h.slot_rev;
    assert!(!h.remove_grant(0, g), "already removed: nothing to remove");
    assert_eq!(h.slot_rev, after);

    assert_eq!(
        h.approve(0, on_0, HOUR),
        Err(Refusal::NoMatchingConfirmation),
        "the cleared confirmation cannot be approved later"
    );
    h.approve(1, on_1, HOUR)
        .expect("the other slot's confirmation still stands");
    pair(&mut h, 0, 5, HOUR);
}

// 27 §1: 可信宿主可按精确确认身份取消; 迟到的批准或取消只作用于原确认。
// pairing.md 2: 用户可显式取消当前确认再导入。
#[test]
fn cancel_names_the_exact_confirmation_and_late_actions_reach_only_the_original() {
    let mut h = Host::new();
    let first = h.import_offer(0, h.offer(1)).unwrap();
    assert_eq!(h.cancel(0, first + 1), Err(Refusal::NoMatchingConfirmation));
    assert_eq!(h.pending[0].map(|p| p.id), Some(first), "wrong identity");
    assert_eq!(
        h.cancel(1, first),
        Err(Refusal::NoMatchingConfirmation),
        "wrong slot"
    );
    let rev = h.slot_rev;
    h.cancel(0, first).expect("exact identity");
    assert!(h.pending[0].is_none());
    assert_eq!(h.slot_rev, rev, "cancel changes no rev");

    // A new confirmation after the cancel; late actions for the first one
    // must neither consume nor clear it.
    let second = h.import_offer(0, h.offer(2)).unwrap();
    assert_eq!(h.cancel(0, first), Err(Refusal::NoMatchingConfirmation));
    assert_eq!(
        h.approve(0, first, HOUR),
        Err(Refusal::NoMatchingConfirmation)
    );
    assert_eq!(h.pending[0].map(|p| p.id), Some(second));
    assert!(h.grants.is_empty() && h.used_offers.is_empty());
    h.approve(0, second, HOUR)
        .expect("the current confirmation");
}

// 27 §1 / 04 §3: 到期即清退; re-importing the same offer later is a new
// confirmation, and a late approval of the expired one must not consume it.
#[test]
fn a_reimported_offer_is_a_new_confirmation() {
    let mut h = Host::new();
    let offer = h.offer(1);
    let old = h.import_offer(0, offer).unwrap();
    h.advance(CONFIRM_WINDOW_MS);
    let new = h
        .import_offer(0, offer)
        .expect("expired one is cleared at import");
    assert_ne!(old, new);
    assert_eq!(
        h.approve(0, old, HOUR),
        Err(Refusal::NoMatchingConfirmation)
    );
    assert_eq!(h.pending[0].map(|p| p.id), Some(new), "new one kept");
    assert!(h.grants.is_empty());
    h.approve(0, new, HOUR).expect("the new confirmation");
}

// 27 §1: 失败释放预约; 04 §7: 满额时保留现有授权并拒绝新批准。
#[test]
fn a_full_slot_refuses_without_leaving_partial_records() {
    let mut h = Host::new();
    for id in 1..=GRANTS_PER_SLOT as u32 {
        pair(&mut h, 0, id, HOUR);
    }
    let extra = h.offer(100);
    let c = h.import_offer(0, extra).unwrap();
    let before = (
        h.grants.len(),
        h.materials.len(),
        h.used_offers.len(),
        h.used_leaves.len(),
    );
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::GrantCapacityFull));
    let after = (
        h.grants.len(),
        h.materials.len(),
        h.used_offers.len(),
        h.used_leaves.len(),
    );
    assert_eq!(before, after);
    assert_eq!(
        h.valid_grants_on(0),
        GRANTS_PER_SLOT,
        "existing grants kept"
    );
}

// 04 §3 / 27 §1 批准被拒: 精确匹配当前确认后，组织禁止、`pair` 关闭、能力不允许、缺少必需的
// 绑定确认、`offerId` 或叶证书已用，拒绝并清退。再次申请须重新导入并确认。
#[test]
fn a_lasting_refusal_retires_the_confirmation_and_publishes_nothing() {
    type Change = fn(&mut Host);
    let plain = Ask::default();
    let write = Ask {
        write: true,
        binding_confirmed: true,
        ..plain
    };
    let get_key = Ask {
        get_key: true,
        binding_confirmed: true,
        ..plain
    };
    let unconfirmed = |ask| Ask {
        binding_confirmed: false,
        ..ask
    };
    // The refusing condition already holds at import, so that a policy change
    // (which advances `rev`) is not what retires the confirmation.
    let cases: [(&str, Ask, u32, u32, Change, Refusal); 8] = [
        (
            "organization",
            plain,
            2,
            2,
            |h| h.organization_allows[0] = false,
            Refusal::OrganizationForbids,
        ),
        (
            "pair off",
            plain,
            2,
            2,
            |h| h.pair_enabled[0] = false,
            Refusal::PairDisabled,
        ),
        (
            "write not allowed",
            write,
            2,
            2,
            |h| h.write_allowed[0] = false,
            Refusal::CapabilityNotAllowed,
        ),
        (
            "get_key not allowed",
            get_key,
            2,
            2,
            |h| h.get_key_allowed[0] = false,
            Refusal::CapabilityNotAllowed,
        ),
        (
            "write without binding",
            unconfirmed(write),
            2,
            2,
            |_| {},
            Refusal::BindingUnconfirmed,
        ),
        (
            "get_key without binding",
            unconfirmed(get_key),
            2,
            2,
            |_| {},
            Refusal::BindingUnconfirmed,
        ),
        ("used offer", plain, 1, 2, |_| {}, Refusal::AlreadyUsed),
        ("used leaf", plain, 2, 1, |_| {}, Refusal::AlreadyUsed),
    ];
    for (name, ask, id, leaf_of, change, refusal) in cases {
        let mut h = Host::new();
        pair(&mut h, 0, 1, HOUR);
        let other = h.import_offer(1, h.offer(50)).unwrap();
        change(&mut h);
        let offer = Offer {
            leaf: h.offer(leaf_of).leaf,
            ..h.offer(id)
        };
        let c = h.import_asking(0, offer, ask).unwrap();
        let before = h.published();
        assert_eq!(h.approve(0, c, HOUR), Err(refusal), "{name}");
        assert!(h.pending[0].is_none(), "{name}: retired");
        assert_eq!(h.published(), before, "{name}: nothing published");
        assert_eq!(
            h.pending[1].map(|p| p.id),
            Some(other),
            "{name}: other slot's confirmation kept"
        );

        // Curing the condition does not bring the old confirmation back.
        h.organization_allows[0] = true;
        h.pair_enabled[0] = true;
        h.write_allowed[0] = true;
        h.get_key_allowed[0] = true;
        assert_eq!(
            h.approve(0, c, HOUR),
            Err(Refusal::NoMatchingConfirmation),
            "{name}: not revived"
        );
        assert_eq!(h.published(), before, "{name}");
        let cured = Ask {
            binding_confirmed: true,
            ..ask
        };
        let fresh = h.import_asking(0, h.offer(3), cured).unwrap();
        h.approve(0, fresh, HOUR)
            .unwrap_or_else(|e| panic!("{name}: a fresh confirmation, got {e:?}"));
    }
}

// 04 §3: 拒绝本身不发布……已用记录。A refused offer and leaf are not spent.
#[test]
fn a_retired_offer_can_be_imported_and_approved_again() {
    let mut h = Host::new();
    let offer = h.offer(1);
    let ask = Ask {
        write: true,
        ..Ask::default()
    };
    let c = h.import_asking(0, offer, ask).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::BindingUnconfirmed));
    let confirmed = Ask {
        binding_confirmed: true,
        ..ask
    };
    let again = h.import_asking(0, offer, confirmed).unwrap();
    assert_ne!(c, again);
    h.approve(0, again, HOUR).expect("offer and leaf unspent");
}

// 04 §3 / 27 §1: 仅因材料暂不可用而失败，保留确认和原截止，重试须重新复核。
#[test]
fn unavailable_material_keeps_the_confirmation_and_its_deadline() {
    for (elapsed, approved) in [
        (CONFIRM_WINDOW_MS - 1, true),
        (CONFIRM_WINDOW_MS, false),
        (CONFIRM_WINDOW_MS + 1, false),
    ] {
        let mut h = Host::new();
        let c = h.import_offer(0, h.offer(1)).unwrap();
        let deadline = h.pending[0].unwrap().deadline;
        let before = h.published();
        h.material_ready = false;
        let mut waited = 0;
        for step in [0, 10_000, 20_000] {
            h.advance(step);
            waited += step;
            assert_eq!(h.approve(0, c, HOUR), Err(Refusal::MaterialUnavailable));
            let kept = h.pending[0].expect("kept");
            assert_eq!((kept.id, kept.deadline), (c, deadline), "not extended");
            assert_eq!(h.published(), before);
            let next = h.offer(2);
            assert_eq!(
                h.import_offer(0, next),
                Err(Refusal::ConfirmationPending),
                "still holds the slot"
            );
        }
        h.material_ready = true;
        h.advance(elapsed - waited);
        let result = h.approve(0, c, HOUR);
        assert!(h.pending[0].is_none(), "consumed or expired");
        if approved {
            result.expect("one millisecond before the original deadline");
        } else {
            assert_eq!(result, Err(Refusal::ConfirmationExpired));
            assert_eq!(h.published(), before);
        }
    }
}

// pairing.md 同槽授权满额，确认仍有效: 仅因容量不足而拒绝时保留原确认和原截止。若随后由同槽授权
// 到期腾出名额，在同次采样中结算并推进一次 `rev`，旧确认失效。须按新版本重新导入、确认并批准.
#[test]
fn a_full_slot_keeps_the_confirmation_until_a_grant_expires() {
    // `probed`: whether a refused retry one millisecond earlier comes first.
    for (late, probed) in [(0, true), (0, false), (1, false)] {
        let mut h = Host::new();
        h.slot_rev = [0; SLOTS];
        for id in 1..GRANTS_PER_SLOT as u32 {
            pair(&mut h, 0, id, HOUR);
        }
        let short = pair(&mut h, 0, 50, 30_000);
        let offer = h.offer(100);
        let c = h.import_offer(0, offer).unwrap();
        let other = h.import_offer(1, h.offer(200)).unwrap();
        let before = h.published();
        assert_eq!(h.slot_rev, [8, 0]);

        if probed {
            h.advance(29_999);
            assert_eq!(h.approve(0, c, HOUR), Err(Refusal::GrantCapacityFull));
            assert_eq!(h.pending[0].map(|p| p.id), Some(c), "kept");
            assert_eq!(h.published(), before);
            h.advance(1);
        } else {
            h.advance(30_000 + late);
        }

        // The expiry is settled once; the old confirmation is refused and
        // cleared without spending the offer, its leaf or a grant identity.
        let next_grant = h.next_grant;
        assert_eq!(h.approve(0, c, HOUR), Err(Refusal::RevisionChanged));
        assert!(h.pending[0].is_none());
        let (grants, materials, offers, leaves, _) = before;
        let settled = (grants, materials, offers, leaves, [9, 0]);
        assert_eq!(h.published(), settled);
        assert_eq!(h.next_grant, next_grant);
        assert!(!h.valid(&h.grant(short)));
        assert_eq!(
            h.approve(0, c, HOUR),
            Err(Refusal::NoMatchingConfirmation),
            "not revived"
        );
        assert_eq!(h.published(), settled, "one expiry counts once");

        let again = h.import_offer(0, offer).expect("imported anew");
        assert_ne!(again, c);
        h.approve(0, again, HOUR).expect("the freed place");
        assert_eq!(h.slot_rev, [10, 0]);
        assert_eq!(h.valid_grants_on(0), GRANTS_PER_SLOT);

        // Full again: the place was freed once, not left open.
        let full = h.import_offer(0, h.offer(101)).unwrap();
        assert_eq!(h.approve(0, full, HOUR), Err(Refusal::GrantCapacityFull));
        assert_eq!(h.slot_rev, [10, 0]);
        h.approve(1, other, HOUR).expect("other slot untouched");
    }
}

// 04 §3: 一次时钟采样发现的到期项……有状态变化时只递增一次. The rule does not
// depend on the slot being full.
#[test]
fn each_clock_sample_settles_the_expired_grants_of_its_slot_once() {
    let mut h = Host::new();
    h.slot_rev = [0; SLOTS];
    pair(&mut h, 0, 1, 10_000);
    pair(&mut h, 0, 2, 10_000);
    let third = pair(&mut h, 0, 3, 20_000);
    pair(&mut h, 1, 4, 10_000);
    assert_eq!(h.slot_rev, [3, 1]);
    let c = h.import_offer(0, h.offer(5)).unwrap();

    h.advance(10_000);
    let next = h.offer(6);
    let d = h
        .import_offer(0, next)
        .expect("the expiry retired the old one");
    assert_ne!(c, d);
    assert_eq!(h.slot_rev, [4, 1], "two grants, one sample, this slot only");

    h.import_offer(1, h.offer(7)).unwrap();
    assert_eq!(h.slot_rev, [4, 2], "the other slot settles its own");

    h.advance(10_000);
    assert_eq!(h.approve(0, d, HOUR), Err(Refusal::RevisionChanged));
    assert_eq!(h.slot_rev, [5, 2], "a later sample counts again");
    assert!(!h.remove_grant(0, third), "already settled");
    assert_eq!(h.slot_rev, [5, 2]);

    // RemoveGrant needs no clock. Before any sample it removes the grant, and
    // the later sample does not count the same grant a second time.
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, 10_000);
    let rev = h.slot_rev[0];
    h.advance(10_000);
    assert!(h.remove_grant(0, g));
    h.import_offer(0, h.offer(2)).unwrap();
    assert_eq!(h.slot_rev[0], rev + 1);
}

// 04 §3 / 27 §1: 重试须重新核对全部条件。A retained confirmation gets no
// credit for an earlier pass, and 仅因 means a lasting refusal wins.
#[test]
fn a_retry_rechecks_everything_and_a_lasting_refusal_wins_over_a_shortage() {
    let mut h = Host::new();
    let c = h.import_offer(0, h.offer(1)).unwrap();
    h.material_ready = false;
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::MaterialUnavailable));
    // The same leaf is spent on the other slot meanwhile.
    h.material_ready = true;
    let same_leaf = Offer {
        leaf: h.offer(1).leaf,
        ..h.offer(2)
    };
    let other = h.import_offer(1, same_leaf).unwrap();
    h.approve(1, other, HOUR).unwrap();
    // Both reasons hold now: spent identity and no material.
    h.material_ready = false;
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::AlreadyUsed));
    assert!(h.pending[0].is_none());

    // Spent identity also wins over a full used-record table.
    let mut h = Host::new();
    for id in 1..=USED_CAP as u32 {
        let g = pair(&mut h, 0, id, HOUR);
        h.revoke(g);
    }
    let c = h.import_offer(0, h.offer(1)).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::AlreadyUsed));
    assert!(h.pending[0].is_none());
    let c = h.import_offer(0, h.offer(9_999)).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::UsedRecordsFull));
    assert_eq!(h.pending[0].map(|p| p.id), Some(c), "shortage alone keeps");
}

// 27 §1: 预检或最终复核发现……均清退; 仅容量不足……则保留. The state changes
// after the precheck passed and before the commit.
#[test]
fn the_final_check_follows_the_same_rule_as_the_precheck() {
    // Lasting: the other slot spends the same leaf first.
    let mut h = Host::new();
    let c = h.import_offer(0, h.offer(1)).unwrap();
    let same_leaf = Offer {
        leaf: h.offer(1).leaf,
        ..h.offer(2)
    };
    let other = h.import_offer(1, same_leaf).unwrap();
    h.review(0, c).expect("precheck");
    h.approve(1, other, HOUR).unwrap();
    let before = h.published();
    assert_eq!(h.commit(0, c, HOUR), Err(Refusal::AlreadyUsed));
    assert!(h.pending[0].is_none());
    assert_eq!(h.published(), before);

    // Lasting: the window ends in between.
    let mut h = Host::new();
    let c = h.import_offer(0, h.offer(1)).unwrap();
    h.advance(CONFIRM_WINDOW_MS - 1);
    h.review(0, c).expect("precheck");
    h.advance(1);
    assert_eq!(h.commit(0, c, HOUR), Err(Refusal::ConfirmationExpired));
    assert!(h.pending[0].is_none() && h.grants.is_empty());

    // Lasting: a grant of the same slot expires in between.
    let mut h = Host::new();
    pair(&mut h, 0, 1, 30_000);
    let c = h.import_offer(0, h.offer(2)).unwrap();
    let rev = h.slot_rev[0];
    h.advance(29_999);
    h.review(0, c).expect("precheck");
    h.advance(1);
    assert_eq!(h.commit(0, c, HOUR), Err(Refusal::RevisionChanged));
    assert!(h.pending[0].is_none());
    assert_eq!((h.grants.len(), h.slot_rev[0]), (1, rev + 1));

    // Shortage: the other slot takes the last used record.
    let mut h = Host::new();
    for id in 1..USED_CAP as u32 {
        let g = pair(&mut h, 0, id, HOUR);
        h.revoke(g);
    }
    let c = h.import_offer(0, h.offer(9_001)).unwrap();
    let other = h.import_offer(1, h.offer(9_002)).unwrap();
    h.review(0, c).expect("precheck");
    h.approve(1, other, HOUR).unwrap();
    let before = h.published();
    assert_eq!(h.commit(0, c, HOUR), Err(Refusal::UsedRecordsFull));
    assert_eq!(h.pending[0].map(|p| p.id), Some(c), "kept");
    assert_eq!(h.published(), before);
}

// 04 §3: 迟到的批准或取消不影响新确认，即使重新导入的是同一提议. Holds in every
// state that would retire or refuse the confirmation it names.
#[test]
fn a_late_approval_never_retires_a_newer_confirmation() {
    for refusing in [false, true] {
        let mut h = Host::new();
        let offer = h.offer(1);
        let old = h.import_offer(0, offer).unwrap();
        h.review(0, old).expect("precheck");
        h.cancel(0, old).unwrap();
        h.pair_enabled[0] = !refusing;
        let new = h.import_offer(0, offer).unwrap();
        assert_eq!(
            h.commit(0, old, HOUR),
            Err(Refusal::NoMatchingConfirmation),
            "late commit"
        );
        assert_eq!(
            h.approve(0, old, HOUR),
            Err(Refusal::NoMatchingConfirmation),
            "late approval"
        );
        assert_eq!(h.cancel(0, old), Err(Refusal::NoMatchingConfirmation));
        assert_eq!(h.pending[0].map(|p| p.id), Some(new), "newer one kept");
        assert!(h.grants.is_empty() && h.used_offers.is_empty());
    }
}

// 04 §3: 组织禁止……时清退. Allowing again does not revive the confirmation,
// even though `rev` is the same as before while the write gate is closed.
#[test]
fn an_organization_ban_retires_the_confirmation_at_once() {
    let mut h = Host::new();
    let c = h.import_offer(0, h.offer(1)).unwrap();
    let other = h.import_offer(1, h.offer(2)).unwrap();
    h.review(0, c).expect("precheck");
    h.set_organization_allows(0, false);
    assert!(h.pending[0].is_none());
    h.set_organization_allows(0, true);
    assert_eq!(h.commit(0, c, HOUR), Err(Refusal::NoMatchingConfirmation));
    assert!(h.grants.is_empty() && h.used_offers.is_empty());
    h.approve(1, other, HOUR).expect("other slot untouched");
    pair(&mut h, 0, 1, HOUR);
}

// 04 §3 / 27 §1 组织禁止: 仅当门控从开变关时推进一次 `rev`，重复禁止或重新允许均不推进.
// `policyRev` is not modelled. The gate and the retired approvals are observed separately.
#[test]
fn an_organization_ban_moves_rev_only_by_closing_the_write_gate() {
    for (gate_open, start, after) in [(false, 0, 0), (true, 1, 2)] {
        let mut h = Host::new();
        h.slot_rev = [0; SLOTS];
        if gate_open {
            assert!(h.allow_external(0));
            assert!(h.allow_external(0), "already open");
        }
        assert_eq!(h.slot_rev, [start, 0]);
        let offer = h.offer(1);
        let c = h.import_offer(0, offer).unwrap();
        let consumed = h.approve_read(0).expect("allowed");
        let in_flight = h.consume_read(0, consumed).expect("approved");
        assert!(h.may_send(in_flight));
        let unused = h.approve_read(0).expect("allowed");
        let other = h.import_offer(1, h.offer(2)).unwrap();
        let other_read = h.approve_read(1).expect("allowed");

        for (step, allows) in [("ban", false), ("ban again", false), ("allow", true)] {
            h.set_organization_allows(0, allows);
            assert_eq!(h.slot_rev, [after, 0], "{step}");
            assert!(!h.external_write[0], "{step}: gate stays closed");
            assert!(h.pending[0].is_none(), "{step}");
            assert!(h.consume_read(0, unused).is_none(), "{step}");
            assert!(!h.may_send(in_flight), "{step}");
            assert_eq!(
                h.approve(0, c, HOUR),
                Err(Refusal::NoMatchingConfirmation),
                "{step}"
            );
            if !allows {
                assert!(!h.allow_external(0), "{step}");
                assert!(h.approve_read(0).is_none(), "{step}");
            }
        }
        assert!(h.grants.is_empty() && h.used_offers.is_empty());
        assert_eq!(h.pending[1].map(|p| p.id), Some(other), "other slot");
        assert!(h.consume_read(1, other_read).is_some(), "other slot");

        // Each right has to be given again on its own.
        let fresh = h.import_offer(0, offer).unwrap();
        assert_ne!(fresh, c);
        h.approve(0, fresh, HOUR).expect("a fresh confirmation");
        let read = h.approve_read(0).expect("allowed");
        let read = h.consume_read(0, read).expect("a fresh approval");
        assert!(h.may_send(read));
        assert!(!h.external_write[0]);
        assert!(h.allow_external(0));
        assert_eq!(h.slot_rev, [after + 2, 0]);
    }
}

// get-key.md 授权与交付: 重复禁止不再推进槽内取钥代际；代际耗尽后该槽拒绝新的外部取钥，不回绕.
// Which number the last generation has is not observable and not settled by the contract.
#[test]
fn only_a_new_ban_uses_up_a_read_generation_and_the_last_one_closes_the_slot() {
    let mut h = Host::new();
    h.read_generation[0] = Some(u64::MAX - 2);
    let mut retired = Vec::new();
    for left in [1, 0] {
        let approval = h.approve_read(0).expect("not exhausted");
        retired.push(h.consume_read(0, approval).expect("approved"));
        for allows in [false, false, true, true] {
            h.set_organization_allows(0, allows);
            assert_eq!(h.read_generation[0], Some(u64::MAX - left));
            assert!(retired.iter().all(|read| !h.may_send(*read)));
        }
    }
    // The last generation still works like any other.
    let approval = h.approve_read(0).expect("not exhausted");
    let last = h.consume_read(0, approval).expect("approved");
    assert!(h.may_send(last));
    let unused = h.approve_read(0).expect("not exhausted");
    let other = h.approve_read(1).expect("other slot");
    let other_read = h.consume_read(1, other).expect("approved");
    let rev = h.slot_rev;

    for allows in [false, false, true, false, true] {
        h.set_organization_allows(0, allows);
        assert_eq!(h.read_generation[0], None, "closed, not wrapped");
        assert!(h.consume_read(0, unused).is_none());
        assert!(h.approve_read(0).is_none());
        assert!(!h.may_send(last) && retired.iter().all(|read| !h.may_send(*read)));
    }
    assert_eq!(h.slot_rev, rev, "the generation is not a public version");

    // Only key reads of this slot are gone.
    assert_eq!(h.read_generation[1], Some(0));
    assert!(h.may_send(other_read), "other slot");
    assert!(h.approve_read(1).is_some(), "other slot");
    pair(&mut h, 0, 1, HOUR);
    assert!(h.allow_external(0));
}

// 04 §1: 对成功提交的 offerId 和 leaf 保留本 epoch 内的已用记录，撤销或过期后不得再兑现。
#[test]
fn used_offer_and_leaf_stay_used_after_revocation_and_expiry() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    h.revoke(g);
    let again = h.offer(1);
    let c = h.import_offer(0, again).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::AlreadyUsed));

    // Same leaf under a fresh offer ID is also spent.
    let mut h = Host::new();
    pair(&mut h, 0, 1, 1_000);
    h.advance(1_000);
    let mut reused_leaf = h.offer(2);
    reused_leaf.leaf = h.offer(1).leaf;
    let c = h.import_offer(0, reused_leaf).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::AlreadyUsed));
}

// 27 §1 + 04 §7: 已用记录达到上限时停止新批准，保留有效 grant，不清表继续。
#[test]
fn used_record_limit_stops_new_approvals_but_keeps_valid_grants() {
    let mut h = Host::new();
    let mut kept = 0;
    for id in 1..=USED_CAP as u32 {
        let g = pair(&mut h, 0, id, HOUR);
        if id == USED_CAP as u32 {
            kept = g;
        } else {
            h.revoke(g); // grant capacity is free; used records are not
        }
    }
    assert_eq!(h.valid_grants_on(0), 1);
    let next = h.offer(USED_CAP as u32 + 1);
    let c = h.import_offer(0, next).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::UsedRecordsFull));
    assert_eq!(h.used_offers.len(), USED_CAP, "records are not evicted");
    let (c, reply) = bind(&mut h, 0, kept);
    assert_eq!(reply, Reply::Bound);
    assert_eq!(h.request(c, target(h.epoch, 0)), Reply::Ok);
}

// 27 §1 批准结果重取: 确认仍有效时只交付原材料; pairing.md 3。
#[test]
fn refetch_returns_only_the_original_material_while_still_valid() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let offer = h.offer(1);
    let records = (h.grants.len(), h.used_offers.len());
    let m = h.refetch(offer, 0).expect("still valid");
    assert_eq!((m.offer, m.grant), (1, g));
    assert_eq!(
        (h.grants.len(), h.used_offers.len()),
        records,
        "no new grant or record"
    );

    let mut other_leaf = offer;
    other_leaf.leaf ^= 0xff;
    assert_eq!(h.refetch(other_leaf, 0), Err(Refusal::NotRetrievable));
    for wrong_context in [
        Offer {
            instance: offer.instance ^ 1,
            ..offer
        },
        Offer {
            epoch: offer.epoch - 1,
            ..offer
        },
    ] {
        assert_eq!(h.refetch(wrong_context, 0), Err(Refusal::NotRetrievable));
    }
    assert_eq!(
        h.refetch(offer, 1),
        Err(Refusal::NotRetrievable),
        "exact target"
    );
    h.revoke(g);
    assert_eq!(h.refetch(offer, 0), Err(Refusal::NotRetrievable));
}

// 27 §1 已绑定请求 / pairing.md 5: `pair` 开关只参与新批准。
#[test]
fn turning_pair_off_blocks_only_new_approvals() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    h.pair_enabled[0] = false;
    let next = h.offer(2);
    let c = h.import_offer(0, next).unwrap();
    assert_eq!(h.approve(0, c, HOUR), Err(Refusal::PairDisabled));
    let (c, reply) = bind(&mut h, 0, g);
    assert_eq!(reply, Reply::Bound);
    assert_eq!(h.request(c, target(h.epoch, 0)), Reply::Ok);
}

// 04 §7: 最多 4 条握手或待 BindTarget; BindTarget 成功前从预绑定池切换到已绑定池。
#[test]
fn pre_bind_pool_is_bounded_and_binding_moves_the_slot() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let leaf = h.grant(g).leaf;
    let conns: Vec<usize> = (0..PRE_BIND_CAP)
        .map(|_| h.connect(leaf).expect("within pre-bind cap"))
        .collect();
    assert_eq!(h.connect(leaf), None, "fifth handshake is closed");
    let t = target(h.epoch, 0);
    assert_eq!(
        h.first_request(conns[0], Method::BindTarget, t, g),
        Reply::Bound
    );
    assert_eq!((h.pre_bind(), h.bound()), (PRE_BIND_CAP - 1, 1));
    assert!(h.connect(leaf).is_some(), "the moved slot is free again");
}

// pairing.md 4: 认证成功后的首帧为 BindTarget。
#[test]
fn a_first_frame_other_than_bind_target_never_binds() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let c = h.connect(h.grant(g).leaf).unwrap();
    let reply = h.first_request(c, Method::GetSlot, target(h.epoch, 0), g);
    assert_ne!(reply, Reply::Bound);
    assert_eq!(h.conns[c].state, ConnState::Closed);
    assert_eq!((h.pre_bind(), h.bound()), (0, 0));
}

// pairing.md 拒绝与分帧: 错目标、错身份、旧代际或失效 grant → FORBIDDEN，绑定失败后关闭;
// 27 §1: 失败归还预绑定额度。
#[test]
fn binding_with_wrong_target_identity_or_dead_grant_is_forbidden_and_closed() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let leaf = h.grant(g).leaf;
    let good = target(h.epoch, 0);
    let mut cases = vec![
        ("wrong slot", leaf, target(h.epoch, 1)),
        ("wrong identity", leaf ^ 0xff, good),
        ("old epoch", leaf, target(h.epoch - 1, 0)),
    ];
    let mut other_instance = good;
    other_instance.instance ^= 1;
    cases.push(("other instance", leaf, other_instance));
    for (name, conn_leaf, t) in cases {
        let c = h.connect(conn_leaf).unwrap();
        assert_eq!(
            h.first_request(c, Method::BindTarget, t, g),
            Reply::Forbidden,
            "{name}"
        );
        assert_eq!(h.conns[c].state, ConnState::Closed, "{name}");
        assert_eq!(h.pre_bind(), 0, "{name}: pre-bind slot returned");
    }
    let before = h.grant(g);

    h.advance(HOUR);
    let c = h.connect(leaf).unwrap();
    assert_eq!(
        h.first_request(c, Method::BindTarget, good, g),
        Reply::Forbidden,
        "expired"
    );
    assert_eq!(
        h.grant(g).deadline,
        before.deadline,
        "a refused bind changes no grant"
    );

    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    h.revoke(g);
    let (c, reply) = bind(&mut h, 0, g);
    assert_eq!(
        (reply, h.conns[c].state),
        (Reply::Forbidden, ConnState::Closed),
        "revoked"
    );
}

// 04 §7 / 27 §1: 已绑定池满时安全应答 BUSY 后关闭; 不改 grant。
#[test]
fn a_full_bound_pool_answers_busy_and_closes() {
    let mut h = Host::new();
    let mut grants = Vec::new();
    for id in 1..=(BOUND_CAP as u32 + 1) {
        let slot = u8::from(id > GRANTS_PER_SLOT as u32);
        grants.push((slot, pair(&mut h, slot, id, HOUR)));
    }
    for &(slot, g) in &grants[..BOUND_CAP] {
        assert_eq!(bind(&mut h, slot, g).1, Reply::Bound);
    }
    let (slot, last) = grants[BOUND_CAP];
    let before = h.grant(last);
    let (c, reply) = bind(&mut h, slot, last);
    assert_eq!(reply, Reply::Busy);
    assert_eq!(h.conns[c].state, ConnState::Closed);
    assert_eq!((h.pre_bind(), h.bound()), (0, BOUND_CAP));
    let after = h.grant(last);
    assert!(after.deadline == before.deadline && !after.revoked && h.valid(&after));
}

// 27 §1 / 04 §7: 每 grant 同时最多一条已绑定连接。The refusal code is not
// written; the second connection must not bind and the first stays bound.
#[test]
fn a_grant_has_at_most_one_bound_connection() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let (first, reply) = bind(&mut h, 0, g);
    assert_eq!(reply, Reply::Bound);
    let (second, reply) = bind(&mut h, 0, g);
    assert_ne!(reply, Reply::Bound);
    assert_eq!(h.conns[second].state, ConnState::Closed);
    assert_eq!(h.conns[first].state, ConnState::Bound(g));
    assert_eq!(h.bound(), 1);
}

// 27 §1 已绑定请求: 每次复核原连接、目标、grant、期限及对应方法权限。
#[test]
fn every_bound_request_rechecks_target_grant_and_deadline() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, 10_000);
    let (c, _) = bind(&mut h, 0, g);
    assert_eq!(h.request(c, target(h.epoch, 0)), Reply::Ok);
    assert_eq!(
        h.request(c, target(h.epoch, 1)),
        Reply::Forbidden,
        "other target"
    );
    h.advance(9_999);
    assert_eq!(h.request(c, target(h.epoch, 0)), Reply::Ok);
    h.advance(1);
    assert_eq!(
        h.request(c, target(h.epoch, 0)),
        Reply::Forbidden,
        "at the deadline"
    );

    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let (c, _) = bind(&mut h, 0, g);
    h.revoke(g);
    assert_eq!(
        h.request(c, target(h.epoch, 0)),
        Reply::Forbidden,
        "revoked"
    );
}

// 27 §1: 断线任务释放所属连接占位和缓冲，grant 与 lease 继续按原期限处理;
// 04 §7: 断开不撤销 grant，不因重连扩大容量。
#[test]
fn disconnect_frees_the_bound_slot_and_keeps_the_original_deadline() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let deadline = h.grant(g).deadline;
    let (c, _) = bind(&mut h, 0, g);
    h.close(c);
    assert_eq!(h.bound(), 0);
    h.advance(1_000);
    let (c2, reply) = bind(&mut h, 0, g);
    assert_eq!(reply, Reply::Bound);
    assert_eq!(h.grant(g).deadline, deadline, "reconnect does not extend");
    h.advance(HOUR);
    assert_eq!(h.request(c2, target(h.epoch, 0)), Reply::Forbidden);
}

// 04 §7: 受控停机后开新 epoch; 不变量: 外部 grant 不跨重启; 已用记录随 epoch。
#[test]
fn a_new_epoch_refuses_old_grants_and_restarts_used_records() {
    let mut h = Host::new();
    let g = pair(&mut h, 0, 1, HOUR);
    let old_leaf = h.grant(g).leaf;
    h.stop_control();
    h.new_epoch();
    let c = h.connect(old_leaf).unwrap();
    let old_target = target(h.epoch - 1, 0);
    assert_eq!(
        h.first_request(c, Method::BindTarget, old_target, g),
        Reply::Forbidden
    );
    let c = h.connect(old_leaf).unwrap();
    let new_target = target(h.epoch, 0);
    assert_eq!(
        h.first_request(c, Method::BindTarget, new_target, g),
        Reply::Forbidden
    );
    assert!(h.used_offers.is_empty());
    pair(&mut h, 0, 1, HOUR); // the same synthetic offer ID is fresh in the new epoch
}
