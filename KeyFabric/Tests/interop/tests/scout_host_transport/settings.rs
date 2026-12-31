//! 设置方法经真实端点的对照（KF-15 的控制方部分）。
//!
//! 预期取自 [设置契约](../../../../Docs/Contracts/0/settings.md) 与
//! [共享说明](../../../../Docs/15-visibility-getkey-sharing-hotreload.md)。同一应用有两个目标，
//! 甲、乙两个控制方管理第一个，丙管理第二个。丙与甲属于同一个所有者。全程只经 `ScoutSession` 发请求，共享与删除
//! 由宿主一侧的公开入口完成。

use std::collections::BTreeSet;

use keynexus_host::ConfigTargetRowSpec;
use keynexus_types::{
    AllowedOperations, AuthMode, BindingId, CanonicalDestination, CatalogEvidence as HostEvidence,
    DisplayLabel, EndpointId, ModelEntryId, OperationKind, ProviderBinding, SettingId,
    SettingObjectAcl, SlotVisibility,
};
use keyscout_core::{ModelView, ReadIntent, SettingChange, SettingView};
use keyscout_types::{
    CatalogEvidence, CredentialRelation, ModelOperation, ModelOperations, OwnerRelation, PageLimit,
    ProviderModelId, SettingLabel, SettingRev,
};

use super::*;

/// 契约中每个 grant 的草稿上限。
const MAX_DRAFTS: usize = 8;
/// 契约中每个 grant 保留的写入结果数与保留时长。
const MAX_RESULTS: u64 = 8;
const RESULT_RETENTION_MS: u64 = 60_000;

fn label(text: &str) -> SettingLabel {
    SettingLabel::new(text).unwrap()
}

fn host_id(id: Id16) -> SettingId {
    SettingId::from_bytes(*id.as_bytes())
}

/// 一个控制方的会话。它只经真实连接看到宿主。
struct Controller {
    session: ScoutSession,
    grant: GrantId,
    next_seq: u64,
}

impl Controller {
    fn pair(served: &Served, scout: &keyscout_transport::Scout, slot: SlotId, owner: u8) -> Self {
        let owner = OwnerId::from_bytes([owner; 16]);
        let offer = scout.begin_pairing(served.trusted(slot)).unwrap();
        let read = decode_pairing_offer_json(&offer.public_offer().unwrap()).unwrap();
        let capabilities = GrantCapabilities {
            preview_config: true,
            edit_own_settings: true,
            ..ALL_BUT_SETTINGS
        };
        let material = served
            .try_grant_with(slot, read, owner, capabilities)
            .unwrap();
        let binding = material.binding_confirmation.as_ref().unwrap();
        let session = offer
            .complete(
                &encode_pairing_approval_json(&material.approval).unwrap(),
                Some(&encode_binding_confirmation_json(binding).unwrap()),
            )
            .unwrap();
        Self {
            session,
            grant: material.approval.grant_id,
            next_seq: 1,
        }
    }

    fn rev(&self) -> Rev {
        Rev(self.session.get_slot().unwrap().rev)
    }

    /// 已受理的写入，不论成功或版本冲突都占用一个序号。
    fn settled(&mut self, intent: WriteIntent<'_>) -> Outcome {
        match self.session.write(intent).unwrap() {
            WriteReport::Settled { seq: used, outcome } => {
                assert_eq!(used, seq(self.next_seq), "凭证写与设置写共用序号");
                self.next_seq += 1;
                outcome
            }
            other => panic!("写入应已受理，实得 {other:?}"),
        }
    }

    /// 未受理的写入不占用序号。
    fn refused(&mut self, intent: WriteIntent<'_>, expected: ErrorCode) {
        let report = self.session.write(intent).unwrap();
        let seq = seq(self.next_seq);
        assert_eq!(
            report,
            WriteReport::Refused {
                seq,
                code: expected
            }
        );
    }

    fn create(&mut self, name: &str) -> Id16 {
        let label = label(name);
        let if_rev = self.rev();
        match self.settled(WriteIntent::CreateSetting {
            if_rev,
            label: &label,
        }) {
            Outcome::SettingCreated { setting_id } => setting_id,
            other => panic!("应得新草稿，实得 {other:?}"),
        }
    }

    fn update(&mut self, setting: Id16, rev: u64, change: SettingChange<'_>) -> Outcome {
        let if_rev = self.rev();
        self.settled(WriteIntent::UpdateOwnSetting {
            if_rev,
            setting_id: setting,
            if_setting_rev: SettingRev::new(rev).unwrap(),
            change,
        })
    }

    fn copy(&mut self, setting: Id16, rev: u64, name: &str) -> Outcome {
        let (label, if_rev) = (label(name), self.rev());
        self.settled(copy_of(setting, rev, &label, if_rev))
    }

    fn copy_refused(&mut self, setting: Id16, rev: u64) {
        let (label, if_rev) = (label("Refused"), self.rev());
        self.refused(copy_of(setting, rev, &label, if_rev), ErrorCode::Forbidden);
    }

    fn preview(&self, setting_id: Id16) -> Result<SettingView, ErrorCode> {
        match self.session.read(ReadIntent::PreviewConfig { setting_id }) {
            Ok(Reply::Setting(view)) => {
                assert_eq!(view.setting_id, setting_id);
                Ok(view)
            }
            Err(ScoutError::Refused(code)) => Err(code),
            other => panic!("预览得到意外结果 {other:?}"),
        }
    }

    /// 逐页读完，每页至多 `limit` 条，ID 严格升序。
    fn list(&self, limit: u8) -> Vec<SettingView> {
        let (mut items, mut cursor) = (Vec::<SettingView>::new(), None);
        loop {
            let intent = ReadIntent::ListSettings {
                cursor: cursor.as_ref(),
                limit: PageLimit::new(limit).unwrap(),
            };
            let page = match self.session.read(intent) {
                Ok(Reply::SettingsPage(page)) => page,
                other => panic!("列表应得一页，实得 {other:?}"),
            };
            assert!(page.items.len() <= usize::from(limit));
            items.extend(page.items);
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let ordered =
            |pair: &[SettingView]| pair[0].setting_id.as_bytes() < pair[1].setting_id.as_bytes();
        assert!(items.windows(2).all(ordered));
        items
    }

    fn ids(&self) -> BTreeSet<[u8; 16]> {
        let items = self.list(PageLimit::MAX).into_iter();
        items.map(|view| *view.setting_id.as_bytes()).collect()
    }

    fn models(&self, setting_id: Id16) -> Result<Vec<ModelView>, ErrorCode> {
        let intent = ReadIntent::ListSettingModels {
            setting_id,
            cursor: None,
            limit: PageLimit::new(PageLimit::MAX).unwrap(),
        };
        match self.session.read(intent) {
            Ok(Reply::ModelsPage(page)) => {
                assert_eq!((page.setting_id, page.next_cursor), (setting_id, None));
                Ok(page.items)
            }
            Err(ScoutError::Refused(code)) => Err(code),
            other => panic!("模型列表得到意外结果 {other:?}"),
        }
    }
}

fn copy_of(setting: Id16, rev: u64, label: &SettingLabel, if_rev: Rev) -> WriteIntent<'_> {
    WriteIntent::CopySetting {
        if_rev,
        setting_id: setting,
        if_setting_rev: SettingRev::new(rev).unwrap(),
        label,
    }
}

fn updated(outcome: Outcome, setting: Id16, rev: u64) -> Option<Id16> {
    match outcome {
        Outcome::UpdatedSetting {
            setting_id,
            setting_rev,
            model_entry_id,
        } if (setting_id, setting_rev) == (setting, rev) => model_entry_id,
        other => panic!("应得版本 {rev}，实得 {other:?}"),
    }
}

fn copied(outcome: Outcome) -> Id16 {
    match outcome {
        Outcome::SettingCreated { setting_id } => setting_id,
        other => panic!("应得副本，实得 {other:?}"),
    }
}

/// 草稿没有绑定，也不引用任何凭证。
fn is_plain_draft(view: &SettingView, name: &str) -> bool {
    view.owner == OwnerRelation::Own
        && view.binding.is_none()
        && view.credential_relation == CredentialRelation::None
        && view.label == label(name)
}

/// 两个控制方共用一个目标，第三个管理同一应用的另一个目标。
pub fn controllers_share_and_copy_settings(run: &RunDirectory) {
    let (host, identity) = prepare_host_with(&[2, 1], issue);
    let control = host.control.clone();
    let served = Served::listen(run, Arc::new(host), control, &identity);
    let host = &served.host;
    let [slot, other_slot] = host.slot_ids[..] else {
        panic!("应有两个目标");
    };
    let scout = ScoutBuilder::new(ScoutClock::at(100_000)).build().unwrap();
    let mut owner = Controller::pair(&served, &scout, slot, 1);
    let mut guest = Controller::pair(&served, &scout, slot, 2);
    let other = Controller::pair(&served, &scout, other_slot, 1);
    let share = |to: &Controller, setting: Id16, can_view: bool, can_copy: bool| {
        let acl = SettingObjectAcl { can_view, can_copy };
        let run = served.control.control_runtime_id();
        host.runtime
            .set_setting_object_acl(&host.profile_id, run, to.grant, host_id(setting), acl)
            .unwrap();
    };
    let rev = owner.rev();

    // 未经共享，谁都看不到宿主自己的设置。
    for controller in [&owner, &guest, &other] {
        assert!(controller.list(PageLimit::MAX).is_empty());
    }

    // 宿主把自己的设置共享出来：看得到绑定与凭证关系，副本两样都没有。
    let hosts_own = Id16::from_bytes(*host.setting_ids[0].as_bytes());
    assert_eq!(guest.preview(hosts_own), Err(ErrorCode::Forbidden));
    share(&guest, hosts_own, true, false);
    let shown = guest.preview(hosts_own).unwrap();
    assert_eq!(shown.owner, OwnerRelation::Shared);
    assert_eq!(shown.credential_relation, CredentialRelation::Target);
    assert!(shown.binding.is_some());
    assert_eq!(owner.preview(hosts_own), Err(ErrorCode::Forbidden));
    let hosts_rev = shown.setting_rev.get();
    guest.copy_refused(hosts_own, hosts_rev);
    share(&guest, hosts_own, true, true);
    let listed = guest.models(hosts_own).unwrap()[0];
    host.runtime
        .set_model_catalog_evidence(
            &host.profile_id,
            host_id(hosts_own),
            ModelEntryId::from_bytes(*listed.model_entry_id.as_bytes()),
            HostEvidence::AuthenticatedCatalog,
        )
        .unwrap();
    let listed = guest.models(hosts_own).unwrap()[0];
    assert_eq!(
        listed.catalog_evidence,
        CatalogEvidence::AuthenticatedCatalog
    );
    let hosts_rev = guest.preview(hosts_own).unwrap().setting_rev.get();
    let from_host = copied(guest.copy(hosts_own, hosts_rev, "From Host"));
    let copy = guest.preview(from_host).unwrap();
    assert!(is_plain_draft(&copy, "From Host") && copy.setting_rev.get() == 0);
    same_models_under_new_ids(&guest, hosts_own, from_host);

    // 甲建草稿并加两个模型。
    let draft = owner.create("Draft");
    assert!(is_plain_draft(&owner.preview(draft).unwrap(), "Draft"));
    let chat = ModelOperations::new(&[ModelOperation::OpenAiChatCompletions]).unwrap();
    let mut entries = Vec::new();
    for (rev, model) in (1..).zip(["model-one", "model-two"]) {
        let change = SettingChange::AddModel {
            provider_model_id: &ProviderModelId::new(model).unwrap(),
            label: &label("Same Label"),
            operations: chat,
        };
        entries.push(updated(owner.update(draft, rev - 1, change), draft, rev).unwrap());
    }

    // 乙没有查看权时一概拒绝，获准查看后仍不能复制，更不能修改。
    assert_eq!(guest.preview(draft), Err(ErrorCode::Forbidden));
    assert_eq!(guest.models(draft), Err(ErrorCode::Forbidden));
    guest.copy_refused(draft, 2);
    share(&guest, draft, true, false);
    assert_eq!(guest.preview(draft).unwrap().owner, OwnerRelation::Shared);
    assert!(guest.ids().contains(draft.as_bytes()));
    guest.copy_refused(draft, 2);
    let rename = label("Taken Over");
    let if_rev = guest.rev();
    guest.refused(
        WriteIntent::UpdateOwnSetting {
            if_rev,
            setting_id: draft,
            if_setting_rev: SettingRev::new(2).unwrap(),
            change: SettingChange::Rename { label: &rename },
        },
        ErrorCode::Forbidden,
    );

    // 获准复制后，过时的源版本是冲突，正确的版本得到独立副本。
    share(&guest, draft, true, true);
    assert_eq!(guest.copy(draft, 1, "Stale"), Outcome::Conflict);
    let copy = copied(guest.copy(draft, 2, "Copy"));
    assert_ne!(copy, draft);
    assert!(is_plain_draft(&guest.preview(copy).unwrap(), "Copy"));
    same_models_under_new_ids(&guest, draft, copy);
    // 副本不带共享关系：甲看不到，也拿不到。
    assert_eq!(owner.preview(copy), Err(ErrorCode::Forbidden));
    owner.copy_refused(copy, 0);

    // 双方各改各的，互不影响。同一版本只成功一次。
    let change = SettingChange::SetModelEnabled {
        model_entry_id: entries[0],
        enabled: false,
    };
    updated(owner.update(draft, 2, change), draft, 3);
    assert_eq!(owner.update(draft, 2, change), Outcome::Conflict);
    let enabled = |models: Vec<ModelView>| models.iter().filter(|model| model.enabled).count();
    assert_eq!(enabled(guest.models(draft).unwrap()), 1);
    assert_eq!(enabled(guest.models(copy).unwrap()), 2);
    let renamed = SettingChange::Rename {
        label: &label("Renamed Copy"),
    };
    updated(guest.update(copy, 0, renamed), copy, 1);
    assert_eq!(owner.preview(draft).unwrap().label, label("Draft"));

    // 撤下共享后立即看不到，已有副本保留。
    share(&guest, draft, false, false);
    assert_eq!(guest.preview(draft), Err(ErrorCode::Forbidden));
    guest.copy_refused(draft, 3);
    assert_eq!(guest.models(copy).unwrap().len(), 2);

    // 宿主删除后重建同名设置：新的一条不继承共享，副本与其他设置不受影响。
    share(&guest, draft, true, true);
    host.runtime
        .delete_setting(&host.profile_id, host_id(draft))
        .unwrap();
    for controller in [&owner, &guest] {
        assert_eq!(controller.preview(draft), Err(ErrorCode::Forbidden));
    }
    let rebuilt = owner.create("Draft");
    assert_ne!(rebuilt, draft);
    assert_eq!(guest.preview(rebuilt), Err(ErrorCode::Forbidden));
    assert_eq!(guest.models(copy).unwrap().len(), 2);

    // 设置写与凭证写共用结果池。甲的结果槽用满后只有甲要等，保留期一过即可继续。
    while owner.next_seq <= MAX_RESULTS {
        owner.create("Filler");
    }
    let (filler, if_rev) = (label("Filler"), owner.rev());
    let create = WriteIntent::CreateSetting {
        if_rev,
        label: &filler,
    };
    owner.refused(create, ErrorCode::Busy);
    let rename = SettingChange::Rename {
        label: &label("Not Held Up"),
    };
    updated(guest.update(copy, 1, rename), copy, 2);
    host.clock.advance(RESULT_RETENTION_MS);
    // 这也越过了连接的空闲期：宿主断开三条连接，授权与设置都还在，下一次读取自动重连。
    for controller in [&owner, &guest, &other] {
        let lost = ScoutError::Exchange(ExchangeError::Lost);
        assert_eq!(controller.session.get_slot().err(), Some(lost));
        controller.session.get_slot().unwrap();
    }

    // 草稿满额只拒绝自己的下一条。
    while owner.list(3).len() < MAX_DRAFTS {
        owner.create("Filler");
    }
    let (one_more, if_rev) = (label("One Too Many"), owner.rev());
    owner.refused(
        WriteIntent::CreateSetting {
            if_rev,
            label: &one_more,
        },
        ErrorCode::LimitExceeded,
    );
    assert_eq!(owner.list(3), owner.list(PageLimit::MAX));
    guest.create("Still Allowed");

    // 另一个目标始终看不到这些设置，即使所有者相同、拿着 ID 也不行。
    assert!(other.list(PageLimit::MAX).is_empty());
    for setting in [hosts_own, rebuilt, copy] {
        assert_eq!(other.preview(setting), Err(ErrorCode::Forbidden));
    }

    // 以上写入都不改变凭证状态。外部凭证写此时仍关闭，不妨碍设置写。
    let now = host.runtime.local_admin(slot).unwrap().snapshot().unwrap();
    assert_eq!((Rev(now.rev), now.credential_rev), (rev, None));

    // 移除甲的授权：乙的副本与另一个目标照常。
    let before = guest.ids();
    host.runtime
        .local_admin(slot)
        .unwrap()
        .remove_grant(owner.grant)
        .unwrap();
    assert!(matches!(
        owner.session.get_slot(),
        Err(ScoutError::Refused(ErrorCode::Forbidden) | ScoutError::Exchange(_))
    ));
    assert_eq!(guest.ids(), before);
    assert_eq!(guest.models(copy).unwrap().len(), 2);
    other.session.get_slot().unwrap();
    scout.stop(LIMIT).unwrap();
}

/// 宿主可信页面上的一行：为 `offer` 新建一条没有模型的设置。
fn new_setting(profile: &keynexus_types::ProfileId, nth: u8, offer: &[u8]) -> ConfigTargetRowSpec {
    ConfigTargetRowSpec {
        profile_id: profile.clone(),
        setting_label: DisplayLabel::new(format!("New {nth}")).unwrap(),
        slot_label: None,
        binding: ProviderBinding {
            binding_id: BindingId::from_bytes([0x71 + nth; 16]),
            provider_id: ProviderId::new("openai").unwrap(),
            endpoint_id: EndpointId::new("primary").unwrap(),
            destination: CanonicalDestination::parse_https("https://api.example.invalid/v1")
                .unwrap(),
            auth_mode: AuthMode::ApiKey,
            allowed_operations: AllowedOperations::single(OperationKind::OpenAiResponses),
        },
        access_policy: SlotAccessPolicy {
            visibility: SlotVisibility::Private,
            pair: true,
            inspect: true,
            write_credential: true,
            preview_config: true,
            write_config: true,
            ..SlotAccessPolicy::private()
        },
        initial_models: Vec::new(),
        offer: decode_pairing_offer_json(offer).unwrap(),
        capabilities: GrantCapabilities {
            renew: false,
            get_key: false,
            preview_config: true,
            edit_own_settings: true,
            ..ALL_BUT_SETTINGS
        },
        grant_ttl_ms: 600_000,
        binding_disclosure: Some(BindingDisclosureSpec {
            audience: "api.example.invalid".to_owned(),
            dialect: ProviderId::new("openai").unwrap(),
            api_version: None,
            auth_scheme: AuthScheme::Bearer,
            scope: None,
            tls_boundary: TlsBoundary::Direct,
        }),
    }
}

/// 控制方先提议，宿主批准时才建立设置与 slot（[多配置流程](../../../../Docs/17-multi-config-catalog.md)
/// 第 3 节）。每份提议只得到自己的一条，失败的一行不影响其他行。
pub fn one_batch_makes_several_settings(run: &RunDirectory) {
    let served = Served::start(run);
    let host = &served.host;
    let scout = ScoutBuilder::new(ScoutClock::at(100_000)).build().unwrap();
    let runtime = served.trusted(host.slot_id).runtime;
    let offers: Vec<_> = (0..3)
        .map(|_| scout.begin_pairing_new_slot(runtime).unwrap())
        .collect();
    let papers: Vec<_> = offers.iter().map(|o| o.public_offer().unwrap()).collect();
    // 第二行误用了第一份提议。
    let rows = (0..)
        .zip([&papers[0], &papers[0], &papers[2]])
        .map(|(nth, paper)| new_setting(&host.profile_id, nth, paper))
        .collect();
    let owner = OwnerId::from_bytes([7; 16]);
    let made = served
        .control
        .approve_config_targets_with_owner(rows, Some(owner))
        .unwrap();
    assert_eq!(made[1].as_ref().err(), Some(&NexusError::Forbidden));
    let made = [&made[0], &made[2]].map(|row| row.as_ref().unwrap());

    let paired = [(&offers[0], made[0]), (&offers[2], made[1])];
    let mut controllers = paired.map(|(offer, row)| {
        let approval = encode_pairing_approval_json(&row.material.approval).unwrap();
        let binding = row.material.binding_confirmation.as_ref().unwrap();
        let binding = encode_binding_confirmation_json(binding).unwrap();
        let import =
            |slot| offer.complete_new_slot(served.trusted(slot), &approval, Some(&binding));
        // 可信页面告知的 slot 与批准不符，提议仍可继续使用。
        let forbidden = ScoutError::Pairing(keyscout_core::PairingError::Forbidden);
        assert_eq!(import(host.slot_id).err(), Some(forbidden));
        let session = import(row.slot_id).unwrap();
        let slot = session.get_slot().unwrap();
        assert_eq!((slot.rev, slot.credential_rev), (row.slot_rev, None));
        Controller {
            session,
            grant: row.grant_id,
            next_seq: 1,
        }
    });

    // 各自只看到、也只能修改自己的那一条。所有者相同也不例外。
    let own = made.map(|row| Id16::from_bytes(*row.setting_id.as_bytes()));
    let operations = ModelOperations::new(&[ModelOperation::OpenAiResponses]).unwrap();
    for (nth, controller) in controllers.iter_mut().enumerate() {
        assert_eq!(controller.ids(), BTreeSet::from([*own[nth].as_bytes()]));
        assert_eq!(controller.preview(own[1 - nth]), Err(ErrorCode::Forbidden));
        let shown = controller.preview(own[nth]).unwrap();
        assert_eq!(shown.owner, OwnerRelation::Own);
        assert!(shown.binding.is_some());
        assert!(controller.models(own[nth]).unwrap().is_empty());
        let change = SettingChange::AddModel {
            provider_model_id: &ProviderModelId::new("model-one").unwrap(),
            label: &label("Model"),
            operations,
        };
        updated(controller.update(own[nth], 0, change), own[nth], 1);
    }

    // 批准不代为开启外部写入。开启其中一条，另一条仍然拒绝。
    for controller in &mut controllers {
        let rev = controller.rev();
        controller.refused(acquire(rev.0), ErrorCode::Unavailable);
    }
    let admin = host.runtime.local_admin(made[0].slot_id).unwrap();
    admin.allow_external(admin.snapshot().unwrap().rev).unwrap();
    let rev = controllers[0].rev();
    assert!(matches!(
        controllers[0].settled(acquire(rev.0)),
        Outcome::Acquired { .. }
    ));
    let rev = controllers[1].rev();
    controllers[1].refused(acquire(rev.0), ErrorCode::Unavailable);
    // 撤销一条的授权，另一条照常。
    admin.remove_grant(controllers[0].grant).unwrap();
    assert!(controllers[0].session.get_slot().is_err());
    controllers[1].session.get_slot().unwrap();
    scout.stop(LIMIT).unwrap();
}

/// 副本的模型定义与来源一致，条目 ID 全部重新分配，目录证据清空。
fn same_models_under_new_ids(reader: &Controller, source: Id16, copy: Id16) {
    let definition = |model: &ModelView| {
        let id = model.provider_model_id.as_str().to_owned();
        (id, model.label, model.operations, model.enabled)
    };
    let sorted = |models: &[ModelView]| {
        let mut all: Vec<_> = models.iter().map(definition).collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    };
    let (source, copy) = (reader.models(source).unwrap(), reader.models(copy).unwrap());
    assert_eq!(source.len(), 2);
    assert_eq!(sorted(&source), sorted(&copy));
    for model in &copy {
        assert!(
            source
                .iter()
                .all(|old| old.model_entry_id != model.model_entry_id)
        );
        assert_eq!(model.catalog_evidence, CatalogEvidence::Unverified);
    }
}
