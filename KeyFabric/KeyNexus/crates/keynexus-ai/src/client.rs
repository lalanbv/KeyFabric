use std::sync::Arc;
use std::time::{Duration, Instant};

use keynexus_core::AuthBuffer;
use keynexus_host::{
    CancellationProbe, DialedConnectionEvidence, LocalNexusRuntime, ProbeTicket, VerifiedConnection,
};
use keynexus_types::limits::{
    CATALOG_PAGE_TIMEOUT_MS, MAX_API_KEY_LEN, MAX_CATALOG_PAGE_ITEMS, MAX_CATALOG_PAGES_PER_ROUND,
};
use keynexus_types::{
    CanonicalDestination, CatalogCompleteness, CatalogPageDraft, CatalogQueryScope,
    CatalogSnapshot, EgressNetworkPolicy, ModelEntryId, NexusError, OperationKind, ProbeEvidence,
    ProbeKind, ProbeResultCode, ProfileId, SettingId, TlsBoundary, UpstreamPageToken,
};
use rustls::client::Resumption;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};

use crate::http::{Request, Response};
use crate::net::{Budget, Dialer, Reading, ResolveHost};
use crate::openai;

const PROBE_TIMEOUT: Duration = Duration::from_millis(CATALOG_PAGE_TIMEOUT_MS);
/// A model may take a while to answer even a tiny request.
const INFERENCE_TIMEOUT: Duration = Duration::from_secs(30);
/// A probe of the model list looks at a sample only.
const SAMPLE_ITEMS: usize = 20;

/// The setting a call acts on. The host resolves its binding, key and permissions.
#[derive(Clone, Copy)]
pub struct SettingTarget<'a> {
    pub runtime: &'a LocalNexusRuntime,
    pub profile_id: &'a ProfileId,
    pub setting_id: SettingId,
}

/// Why no model list was published by this call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FetchError {
    /// The host refused to start, admit or publish.
    Host(NexusError),
    /// The connection or the response failed. Pages published before stay, marked partial.
    Upstream(ProbeResultCode),
}

impl From<NexusError> for FetchError {
    fn from(error: NexusError) -> Self {
        Self::Host(error)
    }
}

/// Runs single, host-admitted requests against the destination a setting is bound to.
///
/// The dialect follows from the operation the caller names, and the host refuses operations
/// the binding does not allow before anything is sent. Only OpenAI operations are known so far.
pub struct ProviderClient {
    dialer: Dialer,
}

impl ProviderClient {
    /// `roots` are the DER certificates to trust; nothing is read from the environment.
    ///
    /// Only direct connections are possible, so a policy that asks for a proxy is refused.
    pub fn new(
        roots: &[&[u8]],
        policy: EgressNetworkPolicy,
        resolver: Arc<dyn ResolveHost>,
    ) -> Result<Self, NexusError> {
        policy.validate()?;
        if policy.tls_boundary != TlsBoundary::Direct {
            return Err(NexusError::InvalidPolicy);
        }
        let mut store = RootCertStore::empty();
        for root in roots {
            store
                .add(CertificateDer::from(*root))
                .map_err(|_| NexusError::InvalidArgument)?;
        }
        if store.is_empty() {
            return Err(NexusError::InvalidArgument);
        }
        // Deprecated for lacking post-quantum key exchange; the other backends need a C toolchain.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| NexusError::Unavailable)?
            .with_root_certificates(store)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        tls.resumption = Resumption::disabled();
        Ok(Self {
            dialer: Dialer {
                tls: Arc::new(tls),
                policy,
                resolver,
                running: Arc::default(),
            },
        })
    }

    /// Checks address, certificate and name of the destination. Reads and sends no key.
    pub fn test_base_url(
        &self,
        target: SettingTarget<'_>,
        cancel: &dyn CancellationProbe,
    ) -> Result<ProbeEvidence, NexusError> {
        self.probe(target, ProbeKind::TestBaseUrl, None, None, |ticket| {
            let cancelled = || cancel.is_cancelled();
            let budget = Budget {
                runtime: target.runtime,
                deadline: Instant::now() + PROBE_TIMEOUT,
                cancelled: &cancelled,
            };
            Ok(self
                .dialer
                .dial(ticket.destination(), &budget)
                .and_then(|connection| {
                    connection.close(&budget);
                    budget.step().map(|_| ())
                }))
        })
    }

    /// Lists models with the key of the setting. `Verified` only where the endpoint is known to
    /// refuse other keys, otherwise a success is `AuthUnverified`.
    pub fn test_authentication(
        &self,
        target: SettingTarget<'_>,
        operation: OperationKind,
        cancel: &dyn CancellationProbe,
    ) -> Result<ProbeEvidence, NexusError> {
        ensure_known(operation)?;
        let kind = ProbeKind::TestAuthentication;
        self.probe(target, kind, Some(operation), None, |ticket| {
            let listed = self.probe_list(target.runtime, ticket, cancel)?;
            Ok(listed.and_then(|()| {
                if openai::list_requires_key(ticket.destination()) {
                    Ok(())
                } else {
                    Err(ProbeResultCode::AuthUnverified)
                }
            }))
        })
    }

    /// Neither `responses` nor `chat/completions` has a free request that exercises it, so the
    /// result is `Unsupported` without a connection. [`Self::test_inference`] is the real check.
    pub fn test_protocol(
        &self,
        target: SettingTarget<'_>,
        operation: OperationKind,
    ) -> Result<ProbeEvidence, NexusError> {
        ensure_known(operation)?;
        let kind = ProbeKind::TestProtocol;
        self.probe(target, kind, Some(operation), None, |_| {
            Ok(Err(ProbeResultCode::Unsupported))
        })
    }

    /// Reads a sample of the model list. Says nothing about access to any model.
    pub fn test_model_list(
        &self,
        target: SettingTarget<'_>,
        operation: OperationKind,
        cancel: &dyn CancellationProbe,
    ) -> Result<ProbeEvidence, NexusError> {
        ensure_known(operation)?;
        let kind = ProbeKind::FetchModels;
        self.probe(target, kind, Some(operation), None, |ticket| {
            self.probe_list(target.runtime, ticket, cancel)
        })
    }

    /// Sends one small fixed prompt to `model`. This may cost money, so the host refuses it
    /// unless the user has confirmed.
    pub fn test_inference(
        &self,
        target: SettingTarget<'_>,
        operation: OperationKind,
        model: ModelEntryId,
        user_confirmed_billable: bool,
        cancel: &dyn CancellationProbe,
    ) -> Result<ProbeEvidence, NexusError> {
        ensure_known(operation)?;
        let confirmed = Some((model, user_confirmed_billable));
        let kind = ProbeKind::TestInference;
        self.probe(target, kind, Some(operation), confirmed, |ticket| {
            let model = ticket
                .provider_model_id()
                .ok_or(NexusError::NoModelSelected)?;
            let (path, body) =
                openai::inference(operation, model).ok_or(NexusError::OperationNotAllowed)?;
            let read = |response: Response<Reading<'_>>| match response.status {
                200 => openai::check_inference(operation, &response.read_json()?)
                    .map_err(|_| ProbeResultCode::ProtocolIncompatible),
                status @ (403 | 404) => {
                    let blames_model = openai::is_model_not_found(&response.read_json()?);
                    Err(match (status, blames_model) {
                        (404, true) => ProbeResultCode::ModelNotFound,
                        (403, true) => ProbeResultCode::ModelPermissionDenied,
                        _ => refusal(status),
                    })
                }
                status => Err(refusal(status)),
            };
            let request = (path, "", Some(body.as_str()));
            self.probe_exchange(
                target.runtime,
                ticket,
                INFERENCE_TIMEOUT,
                request,
                cancel,
                read,
            )
        })
    }

    /// Fetches the model list with the key of the setting and publishes it page by page, up to
    /// the host's limits for one round. Every page is a new connection and a new admission.
    pub fn fetch_models(
        &self,
        target: SettingTarget<'_>,
        operation: OperationKind,
        cancel: &dyn CancellationProbe,
    ) -> Result<CatalogSnapshot, FetchError> {
        ensure_known(operation)?;
        let runtime = target.runtime;
        // Dropping the ticket on any early return ends the round and marks its pages partial.
        let mut ticket = runtime.begin_catalog_refresh(
            target.profile_id,
            target.setting_id,
            CatalogQueryScope::authenticated(Some(operation)),
        )?;
        let mut token: Option<UpstreamPageToken> = None;
        let mut seen = Vec::with_capacity(MAX_CATALOG_PAGES_PER_ROUND);
        loop {
            let attempt = runtime.prepare_catalog_page_attempt(&ticket, token.as_ref())?;
            let page_index = attempt.page_index();
            let cancelled = || cancel.is_cancelled() || attempt.is_cancelled();
            let budget = Budget {
                runtime,
                deadline: Instant::now() + attempt.remaining_budget(),
                cancelled: &cancelled,
            };
            let query = openai::list_query(MAX_CATALOG_PAGE_ITEMS, token.as_ref());
            let result = self.exchange(
                attempt.destination(),
                &budget,
                ("models", &query, None),
                |evidence, auth| {
                    let verified = VerifiedConnection::verify_catalog_page_with_egress_policy(
                        &attempt,
                        evidence,
                        &self.dialer.policy,
                    )?;
                    runtime
                        .admit_catalog_page_auth_into(&attempt, &verified, auth)
                        .map(|_| ())
                },
                read_models,
            )?;
            let (page, decoded_bytes) = result.map_err(FetchError::Upstream)?;
            if let Some(next) = &page.next {
                // The host would refuse this too, but could not say that the upstream is at fault.
                if seen.contains(next) {
                    return Err(FetchError::Upstream(ProbeResultCode::ProtocolIncompatible));
                }
                seen.push(next.clone());
            }
            let is_final = page.next.is_none() || page_index + 1 >= MAX_CATALOG_PAGES_PER_ROUND;
            // 在页解析与续页校验后复核。提前返回由票据封存已经发布的前缀。
            budget.step().map_err(FetchError::Upstream)?;
            attempt.finish();
            let snapshot = runtime.commit_catalog_refresh_page(
                &mut ticket,
                CatalogPageDraft {
                    page_index,
                    items: page.items,
                    decoded_bytes,
                    next_page_token: page.next.clone(),
                    truncated: page.truncated,
                },
                is_final,
            )?;
            // The host also ends the round when its cache is full.
            if is_final || snapshot.completeness != CatalogCompleteness::Loading {
                return Ok(snapshot);
            }
            token = page.next;
        }
    }

    /// Registers a probe with the host, runs it and records its result.
    fn probe(
        &self,
        target: SettingTarget<'_>,
        kind: ProbeKind,
        operation: Option<OperationKind>,
        inference: Option<(ModelEntryId, bool)>,
        run: impl FnOnce(&ProbeTicket) -> Result<Result<(), ProbeResultCode>, NexusError>,
    ) -> Result<ProbeEvidence, NexusError> {
        let started = Instant::now();
        let ticket = target.runtime.begin_probe(
            target.profile_id,
            target.setting_id,
            kind,
            operation,
            inference.map(|(model, _)| model),
            inference.is_some_and(|(_, confirmed)| confirmed),
        )?;
        let code = match run(&ticket)? {
            Ok(()) => ProbeResultCode::Verified,
            Err(code) => code,
        };
        let duration = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        target.runtime.commit_probe_evidence(ticket, code, duration)
    }

    fn probe_list(
        &self,
        runtime: &LocalNexusRuntime,
        ticket: &ProbeTicket,
        cancel: &dyn CancellationProbe,
    ) -> Result<Result<(), ProbeResultCode>, NexusError> {
        let query = openai::list_query(SAMPLE_ITEMS, None);
        let request = ("models", query.as_str(), None);
        self.probe_exchange(
            runtime,
            ticket,
            PROBE_TIMEOUT,
            request,
            cancel,
            |response| read_models(response).map(|_| ()),
        )
    }

    fn probe_exchange<T>(
        &self,
        runtime: &LocalNexusRuntime,
        ticket: &ProbeTicket,
        timeout: Duration,
        request: (&str, &str, Option<&str>),
        cancel: &dyn CancellationProbe,
        read: impl FnOnce(Response<Reading<'_>>) -> Result<T, ProbeResultCode>,
    ) -> Result<Result<T, ProbeResultCode>, NexusError> {
        let attempt = runtime.prepare_probe_attempt(ticket)?;
        let cancelled = || cancel.is_cancelled() || attempt.is_cancelled();
        let budget = Budget {
            runtime,
            deadline: Instant::now() + timeout,
            cancelled: &cancelled,
        };
        self.exchange(
            attempt.destination(),
            &budget,
            request,
            |evidence, auth| {
                let verified = VerifiedConnection::verify_probe_with_egress_policy(
                    &attempt,
                    evidence,
                    &self.dialer.policy,
                )?;
                runtime
                    .admit_probe_auth_into(&attempt, &verified, auth)
                    .map(|_| ())
            },
            read,
        )
    }

    /// Connects, has the key admitted for that connection, sends one request and reads the
    /// response. The outer error is the host's, the inner one is about the upstream.
    fn exchange<T>(
        &self,
        destination: &CanonicalDestination,
        budget: &Budget<'_>,
        (path, query, body): (&str, &str, Option<&str>),
        admit: impl FnOnce(
            &DialedConnectionEvidence,
            &mut AuthBuffer<MAX_API_KEY_LEN>,
        ) -> Result<(), NexusError>,
        read: impl FnOnce(Response<Reading<'_>>) -> Result<T, ProbeResultCode>,
    ) -> Result<Result<T, ProbeResultCode>, NexusError> {
        let request_target = destination.join_operation_path(path)? + query;
        let authority = match destination.port() {
            443 => destination.host().to_string(),
            port => format!("{}:{port}", destination.host()),
        };
        let mut connection = match self.dialer.dial(destination, budget) {
            Ok(connection) => connection,
            Err(code) => return Ok(Err(code)),
        };
        // Cancelled or out of time by now: do not even ask for the key.
        if let Err(code) = budget.step() {
            return Ok(Err(code));
        }
        let mut auth = AuthBuffer::new();
        admit(&connection.evidence(destination), &mut auth)?;
        let encoded = Request {
            target: &request_target,
            authority: &authority,
            body,
        }
        .encode(openai::AUTH_HEADER, auth.as_bytes());
        auth.clear();
        let sent = connection.send(&encoded, budget);
        drop(encoded);
        Ok(sent
            .and_then(|()| Response::read_head(connection.reading(budget)))
            .and_then(read)
            .and_then(|value| {
                // 解析缓冲中的完整响应也可能耗时，在交还成功结果前重查预算。
                budget.step()?;
                Ok(value)
            }))
    }
}

/// Refuses other dialects before the host is asked, so that no key can go out in a wrong form.
fn ensure_known(operation: OperationKind) -> Result<(), NexusError> {
    match operation {
        OperationKind::OpenAiResponses | OperationKind::OpenAiChatCompletions => Ok(()),
        _ => Err(NexusError::OperationNotAllowed),
    }
}

fn read_models(
    response: Response<Reading<'_>>,
) -> Result<(openai::ModelPage, usize), ProbeResultCode> {
    if response.status != 200 {
        return Err(refusal(response.status));
    }
    let body = response.read_json()?;
    openai::parse_models(&body)
        .map(|page| (page, body.len()))
        .map_err(|_| ProbeResultCode::ProtocolIncompatible)
}

/// Result for a status other than `200`. The body is not looked at.
fn refusal(status: u16) -> ProbeResultCode {
    match status {
        300..=399 => ProbeResultCode::UnexpectedRedirect,
        401 => ProbeResultCode::AuthRejected401,
        403 => ProbeResultCode::AuthRejected403,
        429 => ProbeResultCode::RateLimited,
        // There is no code for a failing upstream, and it says nothing about the dialect.
        500..=599 => ProbeResultCode::TransportFailed,
        _ => ProbeResultCode::ProtocolIncompatible,
    }
}
