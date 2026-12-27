//! Non-secret mappings from products that pick the target of a request themselves.
//!
//! A mapping turns what such a product says about its own names into a
//! [`RouteDraft`](keynexus_types::RouteDraft). It opens no files or connections, sees no keys,
//! picks no target and approves nothing: the draft goes through the usual host approval
//! (`11-routing.md` §2-3).

pub mod cc_switch;
