//! FULL policy engine: default deny, deny overrides, obligations union (ADR-013, 014, 025).

use super::context::SecurityContext;
use super::taint::{max_level_from_other_origin, Label};
use serde::Deserialize;
use thiserror::Error;
use tmcp_core::cert::{OutputLevel, Risk};

/// What a matching rule decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    /// Permit the request (subject to the rule's obligations).
    Allow,
    /// Refuse the request; a matching deny overrides every allow.
    Deny,
}

/// What the enforcement point must do when a request is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Obligation {
    /// The server writes a signed audit entry; the host has no log and ignores it.
    Audit,
    /// Ask the user first; the server cannot ask and refuses the call.
    UserConfirm,
    /// The server needs a wallet step-up signature for the call (spec-pq §5.3).
    WalletStepup,
}

/// Conditions of a rule; every condition that is set must hold, an unset one matches anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    /// The tool name equals this.
    #[serde(default)]
    pub tool: Option<String>,
    /// The context's agent id equals this.
    #[serde(default)]
    pub agent: Option<String>,
    /// The context's user id equals this.
    #[serde(default)]
    pub user: Option<String>,
    /// The risk of the request, the higher of the declared and the tool risk, is at most this.
    #[serde(default)]
    pub max_risk: Option<Risk>,
    /// The highest label level from an origin other than the target server is at least this.
    #[serde(default)]
    pub label_level_from_other_origin: Option<OutputLevel>,
}

/// A policy rule: an effect, the conditions under which it applies and its obligations.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Allow or deny when the rule matches.
    pub effect: Effect,
    /// The conditions; the default matches every request.
    #[serde(rename = "match", default)]
    pub r#match: Match,
    /// Obligations added when an allow rule matches.
    #[serde(default)]
    pub obligations: Vec<Obligation>,
}

/// What the policy decides on: one tool call in its context.
pub struct Request<'a> {
    /// The security context of the session.
    pub ctx: &'a SecurityContext,
    /// The tool being called.
    pub tool: &'a str,
    /// The risk the tool's signed record declares.
    pub tool_risk: Risk,
    /// The server the call is for.
    pub target_server: &'a str,
    /// The taint labels on the call.
    pub labels: &'a [Label],
}

/// The policy's answer to a [`Request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Allow or deny.
    pub effect: Effect,
    /// Obligations to carry out, in rule order without repeats; empty on deny.
    pub obligations: Vec<Obligation>,
}

/// The policy denied the request.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("denied by policy")]
pub struct Denied;

/// The policy decision point: an ordered list of rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdp {
    rules: Vec<Rule>,
}

impl Pdp {
    /// A policy of `rules`; no rules denies everything.
    pub fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    /// Rules from a JSON array; unknown fields and malformed input are errors.
    ///
    /// # Errors
    /// A [`serde_json::Error`] for invalid JSON, duplicate keys, input that is not an array of rule objects
    /// (with object `match` and string-array `obligations`), unknown members, a missing
    /// `effect`, a member of the wrong type, or an unknown effect, obligation, risk or level.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        use serde::de::Error;
        let v = tmcp_core::canon::parse_strict(s.as_bytes()).map_err(serde_json::Error::custom)?;
        // serde derives accept positional arrays for structs; require objects.
        let rules = v
            .as_array()
            .ok_or_else(|| serde_json::Error::custom("rules must be an array"))?;
        for r in rules {
            let o = r
                .as_object()
                .ok_or_else(|| serde_json::Error::custom("rule must be an object"))?;
            if o.get("match").is_some_and(|m| !m.is_object()) {
                return Err(serde_json::Error::custom("match must be an object"));
            }
            if let Some(ob) = o.get("obligations") {
                if !ob
                    .as_array()
                    .is_some_and(|a| a.iter().all(|x| x.is_string()))
                {
                    return Err(serde_json::Error::custom(
                        "obligations must be an array of strings",
                    ));
                }
            }
        }
        Ok(Self::new(serde_json::from_value(v)?))
    }

    /// Demonstration policy, not a production default. Its rule list starts with an allow-all
    /// rule, so "default deny" applies only to an empty rule set or to requests that match no
    /// rule. Then internal data from another origin needs confirmation and secret data is denied.
    pub fn demo_policy() -> Self {
        let other = |l| Match {
            label_level_from_other_origin: Some(l),
            ..Match::default()
        };
        Self::new(vec![
            Rule {
                effect: Effect::Allow,
                r#match: Match::default(),
                obligations: vec![Obligation::Audit],
            },
            Rule {
                effect: Effect::Allow,
                r#match: other(OutputLevel::Internal),
                obligations: vec![Obligation::UserConfirm],
            },
            Rule {
                effect: Effect::Deny,
                r#match: other(OutputLevel::Secret),
                obligations: vec![],
            },
        ])
    }

    /// Decide a request: deny if any matching rule denies, allow with the union of the matching
    /// allow rules' obligations if one allows, otherwise deny.
    pub fn decide(&self, req: &Request) -> Decision {
        // ADR-025: a low declared risk never relaxes a high tool risk.
        let risk = req.ctx.risk.max(req.tool_risk);
        let other = max_level_from_other_origin(req.labels, req.target_server);
        let hit = |m: &Match| {
            m.tool.as_deref().is_none_or(|t| t == req.tool)
                && m.agent.as_deref().is_none_or(|a| a == req.ctx.agent_id)
                && m.user.as_deref().is_none_or(|u| u == req.ctx.user_id)
                && m.max_risk.is_none_or(|r| risk <= r)
                && m.label_level_from_other_origin
                    .is_none_or(|l| other.is_some_and(|o| o >= l))
        };
        let mut obligations = Vec::new();
        let mut allowed = false;
        for r in self.rules.iter().filter(|r| hit(&r.r#match)) {
            match r.effect {
                Effect::Deny => {
                    return Decision {
                        effect: Effect::Deny,
                        obligations: vec![],
                    }
                }
                Effect::Allow => {
                    allowed = true;
                    for o in &r.obligations {
                        if !obligations.contains(o) {
                            obligations.push(*o);
                        }
                    }
                }
            }
        }
        if allowed {
            Decision {
                effect: Effect::Allow,
                obligations,
            }
        } else {
            Decision {
                effect: Effect::Deny,
                obligations: vec![],
            }
        }
    }
}

/// Server-side enforcement point: the obligations of an allowed request.
///
/// # Errors
/// [`Denied`] if the policy denies the request.
pub fn server_pep(pdp: &Pdp, req: &Request) -> Result<Vec<Obligation>, Denied> {
    enforce(pdp, req)
}

/// Host-side enforcement point; called before a cross-server call.
///
/// # Errors
/// [`Denied`] if the policy denies the request.
pub fn host_pep(pdp: &Pdp, req: &Request) -> Result<Vec<Obligation>, Denied> {
    enforce(pdp, req)
}

fn enforce(pdp: &Pdp, req: &Request) -> Result<Vec<Obligation>, Denied> {
    let d = pdp.decide(req);
    match d.effect {
        Effect::Allow => Ok(d.obligations),
        Effect::Deny => Err(Denied),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(risk: Risk) -> SecurityContext {
        SecurityContext {
            sid: "s".into(),
            user_id: "u".into(),
            agent_id: "a".into(),
            delegation: vec![],
            risk,
        }
    }

    fn req<'a>(c: &'a SecurityContext, tr: Risk, labels: &'a [Label]) -> Request<'a> {
        Request {
            ctx: c,
            tool: "t",
            tool_risk: tr,
            target_server: "x",
            labels,
        }
    }

    fn lab(o: &str, l: OutputLevel) -> Label {
        Label { o: o.into(), l }
    }

    #[test]
    fn wallet_stepup_obligation_parses_and_unknown_ones_still_fail() {
        let p = Pdp::from_json(r#"[{"effect":"allow","obligations":["audit","wallet_stepup"]}]"#)
            .unwrap();
        let c = ctx(Risk::Low);
        assert_eq!(
            server_pep(&p, &req(&c, Risk::Low, &[])),
            Ok(vec![Obligation::Audit, Obligation::WalletStepup])
        );
        for bad in ["walletstepup", "wallet-stepup", "WalletStepup", "stepup"] {
            let j = format!(r#"[{{"effect":"allow","obligations":["{bad}"]}}]"#);
            assert!(Pdp::from_json(&j).is_err(), "{bad}");
        }
    }

    #[test]
    fn empty_denies() {
        let c = ctx(Risk::Low);
        let p = Pdp::new(vec![]);
        assert_eq!(p.decide(&req(&c, Risk::Low, &[])).effect, Effect::Deny);
        assert_eq!(server_pep(&p, &req(&c, Risk::Low, &[])), Err(Denied));
    }

    #[test]
    fn deny_overrides_and_union() {
        let c = ctx(Risk::Low);
        let p = Pdp::from_json(
            r#"[{"effect":"allow","obligations":["audit"]},
                {"effect":"allow","match":{"tool":"t"},"obligations":["audit","user_confirm"]},
                {"effect":"allow","match":{"tool":"other"},"obligations":[]}]"#,
        )
        .unwrap();
        let d = p.decide(&req(&c, Risk::Low, &[]));
        assert_eq!(
            d.obligations,
            vec![Obligation::Audit, Obligation::UserConfirm]
        );
        let p = Pdp::from_json(
            r#"[{"effect":"allow","obligations":["audit"]},
                {"effect":"deny","match":{"user":"u"},"obligations":["audit"]}]"#,
        )
        .unwrap();
        let d = p.decide(&req(&c, Risk::Low, &[]));
        assert_eq!(
            d,
            Decision {
                effect: Effect::Deny,
                obligations: vec![]
            }
        );
        assert_eq!(host_pep(&p, &req(&c, Risk::Low, &[])), Err(Denied));
    }

    #[test]
    fn max_risk_boundary_and_low_claim() {
        let p = Pdp::from_json(r#"[{"effect":"allow","match":{"max_risk":"medium"}}]"#).unwrap();
        let low = ctx(Risk::Low);
        assert_eq!(
            p.decide(&req(&low, Risk::Medium, &[])).effect,
            Effect::Allow
        );
        assert_eq!(p.decide(&req(&low, Risk::High, &[])).effect, Effect::Deny);
        let high = ctx(Risk::High);
        assert_eq!(p.decide(&req(&high, Risk::Low, &[])).effect, Effect::Deny);
        let med = ctx(Risk::Medium);
        assert_eq!(p.decide(&req(&med, Risk::Low, &[])).effect, Effect::Allow);
    }

    #[test]
    fn match_fields_agent_user_tool() {
        let c = ctx(Risk::Low);
        let p =
            Pdp::from_json(r#"[{"effect":"allow","match":{"tool":"t","agent":"a","user":"u"}}]"#)
                .unwrap();
        assert_eq!(p.decide(&req(&c, Risk::Low, &[])).effect, Effect::Allow);
        let p = Pdp::from_json(r#"[{"effect":"allow","match":{"agent":"zz"}}]"#).unwrap();
        assert_eq!(p.decide(&req(&c, Risk::Low, &[])).effect, Effect::Deny);
    }

    #[test]
    fn own_origin_labels_ignored() {
        let c = ctx(Risk::Low);
        let own = [lab("x", OutputLevel::Secret)];
        let d = Pdp::demo_policy().decide(&req(&c, Risk::Low, &own));
        assert_eq!(
            d,
            Decision {
                effect: Effect::Allow,
                obligations: vec![Obligation::Audit]
            }
        );
    }

    #[test]
    fn demo_policy_levels() {
        let c = ctx(Risk::Low);
        let pdp = Pdp::demo_policy();
        let pubm = [lab("y", OutputLevel::Public)];
        assert_eq!(
            server_pep(&pdp, &req(&c, Risk::Low, &pubm)),
            Ok(vec![Obligation::Audit])
        );
        let int = [lab("y", OutputLevel::Internal)];
        assert_eq!(
            host_pep(&pdp, &req(&c, Risk::Low, &int)),
            Ok(vec![Obligation::Audit, Obligation::UserConfirm])
        );
        let sec = [lab("y", OutputLevel::Secret), lab("x", OutputLevel::Public)];
        assert_eq!(host_pep(&pdp, &req(&c, Risk::Low, &sec)), Err(Denied));
    }

    #[test]
    fn bad_json() {
        assert!(Pdp::from_json("[{").is_err());
        assert!(Pdp::from_json(r#"{"effect":"allow"}"#).is_err());
        assert!(Pdp::from_json(r#"[{"effect":"maybe"}]"#).is_err());
        assert!(Pdp::from_json(r#"[{"effect":"allow","bogus":1}]"#).is_err());
        assert!(Pdp::from_json(r#"[{"effect":"allow","match":{"bogus":1}}]"#).is_err());
        assert!(Pdp::from_json("[]").is_ok());
    }
}

#[cfg(test)]
mod edge_tests {
    use super::*;

    fn ctx_with(agent: &str, user: &str, risk: Risk) -> SecurityContext {
        SecurityContext {
            sid: "s".into(),
            user_id: user.into(),
            agent_id: agent.into(),
            delegation: vec![],
            risk,
        }
    }

    fn ctx(risk: Risk) -> SecurityContext {
        ctx_with("a", "u", risk)
    }

    fn req<'a>(
        c: &'a SecurityContext,
        tool: &'a str,
        tr: Risk,
        labels: &'a [Label],
    ) -> Request<'a> {
        Request {
            ctx: c,
            tool,
            tool_risk: tr,
            target_server: "target",
            labels,
        }
    }

    fn lab(o: &str, l: OutputLevel) -> Label {
        Label { o: o.into(), l }
    }

    fn eff(p: &Pdp, r: &Request) -> Effect {
        p.decide(r).effect
    }

    fn deny() -> Decision {
        Decision {
            effect: Effect::Deny,
            obligations: vec![],
        }
    }

    // AC: a rule with no match fields matches every request.
    #[test]
    fn empty_match_matches_everything() {
        let p = Pdp::from_json(r#"[{"effect":"allow","match":{}}]"#).unwrap();
        let c = ctx_with("any-agent", "any-user", Risk::High);
        let ls = [lab("other", OutputLevel::Secret)];
        assert_eq!(
            eff(&p, &req(&c, "whatever", Risk::High, &ls)),
            Effect::Allow
        );
        let p = Pdp::from_json(r#"[{"effect":"allow"}]"#).unwrap();
        assert_eq!(eff(&p, &req(&c, "", Risk::High, &[])), Effect::Allow);
    }

    // AC: rules exist but none matches -> deny.
    #[test]
    fn no_matching_rule_denies() {
        let c = ctx(Risk::Low);
        let p = Pdp::from_json(
            r#"[{"effect":"allow","match":{"tool":"other"},"obligations":["audit"]}]"#,
        )
        .unwrap();
        assert_eq!(p.decide(&req(&c, "t", Risk::Low, &[])), deny());
    }

    // AC: deny wins in any order; obligations on deny are dropped.
    #[test]
    fn deny_with_obligations_ignored_and_order_independent() {
        let c = ctx(Risk::Low);
        for json in [
            r#"[{"effect":"deny","obligations":["audit","user_confirm"]},{"effect":"allow","obligations":["audit"]}]"#,
            r#"[{"effect":"allow","obligations":["audit"]},{"effect":"deny","obligations":["user_confirm"]}]"#,
        ] {
            let p = Pdp::from_json(json).unwrap();
            assert_eq!(p.decide(&req(&c, "t", Risk::Low, &[])), deny(), "{json}");
        }
    }

    // A deny that does not match does not block the allow.
    #[test]
    fn non_matching_deny_does_not_block() {
        let c = ctx(Risk::Low);
        let p = Pdp::from_json(
            r#"[{"effect":"allow","obligations":["audit"]},{"effect":"deny","match":{"tool":"rm"}}]"#,
        )
        .unwrap();
        assert_eq!(
            server_pep(&p, &req(&c, "t", Risk::Low, &[])),
            Ok(vec![Obligation::Audit])
        );
        assert_eq!(server_pep(&p, &req(&c, "rm", Risk::Low, &[])), Err(Denied));
    }

    #[test]
    fn allow_without_obligations_is_empty() {
        let c = ctx(Risk::Low);
        let p = Pdp::from_json(r#"[{"effect":"allow"}]"#).unwrap();
        assert_eq!(server_pep(&p, &req(&c, "t", Risk::Low, &[])), Ok(vec![]));
    }

    // AC: max_risk is inclusive; effective risk = max(declared, tool). Full 3x3x3 grid.
    #[test]
    fn max_risk_boundaries() {
        let all = [Risk::Low, Risk::Medium, Risk::High];
        for (name, cap) in [
            ("low", Risk::Low),
            ("medium", Risk::Medium),
            ("high", Risk::High),
        ] {
            let p = Pdp::from_json(&format!(
                r#"[{{"effect":"allow","match":{{"max_risk":"{name}"}}}}]"#
            ))
            .unwrap();
            for d in all {
                for t in all {
                    let c = ctx(d);
                    let want = if d.max(t) <= cap {
                        Effect::Allow
                    } else {
                        Effect::Deny
                    };
                    assert_eq!(
                        eff(&p, &req(&c, "t", t, &[])),
                        want,
                        "cap={cap:?} decl={d:?} tool={t:?}"
                    );
                }
            }
        }
    }

    // AC (ADR-025): declared Low + tool High vs max_risk Medium -> no match -> deny.
    #[test]
    fn low_declared_never_relaxes_high_tool() {
        let p = Pdp::from_json(r#"[{"effect":"allow","match":{"max_risk":"medium"}}]"#).unwrap();
        let c = ctx(Risk::Low);
        assert_eq!(eff(&p, &req(&c, "t", Risk::High, &[])), Effect::Deny);
        assert_eq!(eff(&p, &req(&c, "t", Risk::Medium, &[])), Effect::Allow);
    }

    // AC: declared High + tool Low -> effective High.
    #[test]
    fn high_declared_raises_effective_risk() {
        let p = Pdp::from_json(r#"[{"effect":"allow","match":{"max_risk":"medium"}}]"#).unwrap();
        let c = ctx(Risk::High);
        assert_eq!(eff(&p, &req(&c, "t", Risk::Low, &[])), Effect::Deny);
    }

    // AC: label_level_from_other_origin means ">= level"; both sides of each level.
    #[test]
    fn label_level_threshold_boundaries() {
        let levels = [
            OutputLevel::Public,
            OutputLevel::Internal,
            OutputLevel::Secret,
        ];
        for (name, th) in [
            ("public", OutputLevel::Public),
            ("internal", OutputLevel::Internal),
            ("secret", OutputLevel::Secret),
        ] {
            let p = Pdp::from_json(&format!(
                r#"[{{"effect":"allow","match":{{"label_level_from_other_origin":"{name}"}}}}]"#
            ))
            .unwrap();
            let c = ctx(Risk::Low);
            for l in levels {
                let ls = [lab("other", l)];
                let want = if l >= th { Effect::Allow } else { Effect::Deny };
                assert_eq!(
                    eff(&p, &req(&c, "t", Risk::Low, &ls)),
                    want,
                    "th={th:?} l={l:?}"
                );
            }
            // No labels: a label-conditioned rule never matches, even at "public".
            assert_eq!(eff(&p, &req(&c, "t", Risk::Low, &[])), Effect::Deny);
            // Only own-origin labels: same as no labels.
            let own = [lab("target", OutputLevel::Secret)];
            assert_eq!(eff(&p, &req(&c, "t", Risk::Low, &own)), Effect::Deny);
        }
    }

    #[test]
    fn demo_policy_empty_labels() {
        let c = ctx(Risk::High);
        assert_eq!(
            host_pep(&Pdp::demo_policy(), &req(&c, "t", Risk::High, &[])),
            Ok(vec![Obligation::Audit])
        );
    }

    // Many origins, mixed levels: the highest other-origin level decides.
    #[test]
    fn demo_policy_many_origins_mixed() {
        let c = ctx(Risk::Low);
        let pdp = Pdp::demo_policy();
        let mut ls: Vec<Label> = (0..50)
            .map(|i| lab(&format!("s{i}"), OutputLevel::Public))
            .collect();
        assert_eq!(
            host_pep(&pdp, &req(&c, "t", Risk::Low, &ls)),
            Ok(vec![Obligation::Audit])
        );
        ls.push(lab("s7", OutputLevel::Internal));
        assert_eq!(
            host_pep(&pdp, &req(&c, "t", Risk::Low, &ls)),
            Ok(vec![Obligation::Audit, Obligation::UserConfirm])
        );
        ls.insert(0, lab("s99", OutputLevel::Secret));
        assert_eq!(host_pep(&pdp, &req(&c, "t", Risk::Low, &ls)), Err(Denied));
    }

    // AC: own-origin secret ignored even mixed with others; duplicates harmless.
    #[test]
    fn own_origin_secret_ignored_with_others() {
        let c = ctx(Risk::Low);
        let ls = [
            lab("target", OutputLevel::Secret),
            lab("target", OutputLevel::Secret),
            lab("b", OutputLevel::Internal),
            lab("b", OutputLevel::Internal),
        ];
        assert_eq!(
            host_pep(&Pdp::demo_policy(), &req(&c, "t", Risk::Low, &ls)),
            Ok(vec![Obligation::Audit, Obligation::UserConfirm])
        );
    }

    // Origin comparison is exact: a case/whitespace variant of the target is another origin.
    #[test]
    fn origin_case_variant_is_other_origin() {
        let c = ctx(Risk::Low);
        for o in ["TARGET", "Target", "target "] {
            let ls = [lab(o, OutputLevel::Secret)];
            assert_eq!(
                host_pep(&Pdp::demo_policy(), &req(&c, "t", Risk::Low, &ls)),
                Err(Denied),
                "{o}"
            );
        }
    }

    // AC: agent/user/tool match exactly (no case folding, no glob, no prefix).
    #[test]
    fn exact_identity_and_tool_match() {
        let c = ctx_with("agent-1", "alice", Risk::Low);
        for m in [
            r#"{"agent":"Agent-1"}"#,
            r#"{"agent":"agent-"}"#,
            r#"{"agent":"agent-1 "}"#,
            r#"{"user":"Alice"}"#,
            r#"{"user":""}"#,
            r#"{"tool":"read*"}"#,
            r#"{"tool":"*"}"#,
            r#"{"tool":"rea"}"#,
            r#"{"tool":"READ_FILE"}"#,
            r#"{"agent":"alice"}"#,
            r#"{"user":"agent-1"}"#,
        ] {
            let p = Pdp::from_json(&format!(r#"[{{"effect":"allow","match":{m}}}]"#)).unwrap();
            assert_eq!(
                eff(&p, &req(&c, "read_file", Risk::Low, &[])),
                Effect::Deny,
                "{m}"
            );
        }
        let p = Pdp::from_json(
            r#"[{"effect":"allow","match":{"agent":"agent-1","user":"alice","tool":"read_file"}}]"#,
        )
        .unwrap();
        assert_eq!(
            eff(&p, &req(&c, "read_file", Risk::Low, &[])),
            Effect::Allow
        );
    }

    // AC: obligations union is deduplicated, first-seen order, deterministic.
    #[test]
    fn obligations_order_deterministic() {
        let c = ctx(Risk::Low);
        let p = Pdp::from_json(
            r#"[{"effect":"allow","obligations":["user_confirm","user_confirm"]},
                {"effect":"allow","obligations":["audit","user_confirm"]}]"#,
        )
        .unwrap();
        let a = p.decide(&req(&c, "t", Risk::Low, &[]));
        let b = p.decide(&req(&c, "t", Risk::Low, &[]));
        assert_eq!(
            a.obligations,
            vec![Obligation::UserConfirm, Obligation::Audit]
        );
        assert_eq!(a, b);
    }

    // AC: both PEPs share one PDP and give the same decision.
    #[test]
    fn host_and_server_pep_agree() {
        let pdp = Pdp::demo_policy();
        let custom = Pdp::from_json(
            r#"[{"effect":"allow","match":{"max_risk":"medium"},"obligations":["audit"]},
                {"effect":"deny","match":{"label_level_from_other_origin":"internal"}}]"#,
        )
        .unwrap();
        let levels = [
            None,
            Some(OutputLevel::Public),
            Some(OutputLevel::Internal),
            Some(OutputLevel::Secret),
        ];
        for p in [&pdp, &custom] {
            for risk in [Risk::Low, Risk::Medium, Risk::High] {
                let c = ctx(risk);
                for lv in levels {
                    let ls: Vec<Label> = lv.into_iter().map(|l| lab("o", l)).collect();
                    let r = req(&c, "t", risk, &ls);
                    assert_eq!(server_pep(p, &r), host_pep(p, &r));
                }
            }
        }
    }

    // AC: malformed rule JSON, wrong case, unknown values and unknown fields are errors.
    #[test]
    fn json_rejections() {
        for bad in [
            "",
            "null",
            "{}",
            r#"[{"effect":"Allow"}]"#,
            r#"[{"effect":"DENY"}]"#,
            r#"[{}]"#,
            r#"[{"effect":null}]"#,
            r#"[{"effect":"allow","obligations":["log"]}]"#,
            r#"[{"effect":"allow","obligations":["Audit"]}]"#,
            r#"[{"effect":"allow","obligations":["userConfirm"]}]"#,
            r#"[{"effect":"allow","obligations":"audit"}]"#,
            r#"[{"effect":"allow","match":[{"tool":"t"}]}]"#,
            r#"[{"effect":"allow","match":{"tool":1}}]"#,
            r#"[{"effect":"allow","match":{"tool":["t"]}}]"#,
            r#"[{"effect":"allow","match":{"max_risk":"critical"}}]"#,
            r#"[{"effect":"allow","match":{"max_risk":"Medium"}}]"#,
            r#"[{"effect":"allow","match":{"label_level_from_other_origin":"top_secret"}}]"#,
            r#"[{"effect":"allow","match":{"Tool":"t"}}]"#,
            r#"[{"effect":"allow","priority":1}]"#,
            r#"{"rules":[{"effect":"allow"}]}"#,
            r#"[{"effect":"allow"}] trailing"#,
        ] {
            assert!(Pdp::from_json(bad).is_err(), "accepted: {bad}");
        }
    }

    // AC: "match" (and a rule) must be a JSON object. serde's derived struct visitor also
    // accepts a sequence, so `"match":[]` parses as an empty (match-all) Match and
    // `"match":["t"]` as `tool:"t"`; `["allow"]` parses as an allow-all rule.
    #[test]
    fn match_or_rule_as_array_rejected() {
        for bad in [
            r#"[{"effect":"allow","match":[]}]"#,
            r#"[{"effect":"allow","match":["t"]}]"#,
            r#"[["allow"]]"#,
        ] {
            assert!(Pdp::from_json(bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn empty_rules_array_denies() {
        let p = Pdp::from_json("[]").unwrap();
        let c = ctx(Risk::Low);
        assert_eq!(host_pep(&p, &req(&c, "t", Risk::Low, &[])), Err(Denied));
    }

    // Performance sanity: 1000 rules decide in under 50 ms.
    #[test]
    fn thousand_rules_fast() {
        let mut s = String::from("[");
        for i in 0..1000 {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                r#"{{"effect":"allow","match":{{"tool":"t{i}"}},"obligations":["audit"]}}"#
            ));
        }
        s.push_str(r#",{"effect":"allow","obligations":["user_confirm"]}]"#);
        let p = Pdp::from_json(&s).unwrap();
        let c = ctx(Risk::Low);
        let ls = [lab("o", OutputLevel::Internal)];
        let start = std::time::Instant::now();
        let d = p.decide(&req(&c, "t999", Risk::Low, &ls));
        let el = start.elapsed();
        assert_eq!(
            d.obligations,
            vec![Obligation::Audit, Obligation::UserConfirm]
        );
        assert!(el < std::time::Duration::from_millis(50), "{el:?}");
    }
}

#[cfg(test)]
mod edge_tests_fw1_21 {
    //! FW1-21 (proto-m9): pins the "default deny" cases the `demo_policy` doc names, and that
    //! `demo_policy` really starts with an allow-all rule.
    use super::*;

    fn ctx(agent: &str, user: &str, risk: Risk) -> SecurityContext {
        SecurityContext {
            sid: "s".into(),
            user_id: user.into(),
            agent_id: agent.into(),
            delegation: vec![],
            risk,
        }
    }

    fn req<'a>(
        c: &'a SecurityContext,
        tool: &'a str,
        tr: Risk,
        labels: &'a [Label],
    ) -> Request<'a> {
        Request {
            ctx: c,
            tool,
            tool_risk: tr,
            target_server: "target",
            labels,
        }
    }

    fn lab(o: &str, l: OutputLevel) -> Label {
        Label { o: o.into(), l }
    }

    const RISKS: [Risk; 3] = [Risk::Low, Risk::Medium, Risk::High];

    fn deny() -> Decision {
        Decision {
            effect: Effect::Deny,
            obligations: vec![],
        }
    }

    /// Empty rule set: every request is denied, whatever its tool, identity, risk or labels.
    #[test]
    fn empty_rule_set_denies_every_request() {
        let ls = [lab("other", OutputLevel::Public)];
        for p in [Pdp::new(vec![]), Pdp::from_json("[]").unwrap()] {
            for risk in RISKS {
                let c = ctx("", "", risk);
                for tool in ["", "t", "tools/call"] {
                    for labels in [&[][..], &ls[..]] {
                        let r = req(&c, tool, risk, labels);
                        assert_eq!(p.decide(&r), deny(), "{tool:?} {risk:?}");
                        assert_eq!(server_pep(&p, &r), Err(Denied));
                        assert_eq!(host_pep(&p, &r), Err(Denied));
                    }
                }
            }
        }
    }

    /// Unmatched request: each match field misses by itself and the request is denied,
    /// while the same rule set allows the request that does match.
    #[test]
    fn request_matching_no_rule_is_denied() {
        let c = ctx("a", "u", Risk::Medium);
        let ls = [lab("other", OutputLevel::Internal)];
        for (m, tool, tr, labels) in [
            (r#"{"tool":"x"}"#, "t", Risk::Low, &ls[..]),
            (r#"{"agent":"b"}"#, "t", Risk::Low, &ls[..]),
            (r#"{"user":"v"}"#, "t", Risk::Low, &ls[..]),
            (r#"{"max_risk":"low"}"#, "t", Risk::Low, &ls[..]),
            (
                r#"{"label_level_from_other_origin":"secret"}"#,
                "t",
                Risk::Low,
                &ls[..],
            ),
            (
                r#"{"label_level_from_other_origin":"public"}"#,
                "t",
                Risk::Low,
                &[][..],
            ),
        ] {
            let p = Pdp::from_json(&format!(
                r#"[{{"effect":"allow","match":{m},"obligations":["audit"]}}]"#
            ))
            .unwrap();
            assert_eq!(p.decide(&req(&c, tool, tr, labels)), deny(), "{m}");
        }
        let p = Pdp::from_json(
            r#"[{"effect":"allow","match":{"tool":"t","agent":"a","user":"u","max_risk":"medium",
                 "label_level_from_other_origin":"internal"},"obligations":["audit"]}]"#,
        )
        .unwrap();
        assert_eq!(
            server_pep(&p, &req(&c, "t", Risk::Low, &ls)),
            Ok(vec![Obligation::Audit])
        );
    }

    /// A rule set with only deny rules denies both the requests it matches and those it
    /// does not: a missed deny is not an allow.
    #[test]
    fn deny_only_rule_set_denies_unmatched_requests() {
        let p = Pdp::from_json(r#"[{"effect":"deny","match":{"tool":"rm"}}]"#).unwrap();
        let c = ctx("a", "u", Risk::Low);
        assert_eq!(p.decide(&req(&c, "t", Risk::Low, &[])), deny());
        assert_eq!(p.decide(&req(&c, "rm", Risk::Low, &[])), deny());
    }

    /// Deny overrides: when an allow and a deny both match, the result is deny, whatever the
    /// order, the specificity of the allow, or the obligations attached to the allow.
    #[test]
    fn deny_overrides_allow_when_both_match() {
        let c = ctx("a", "u", Risk::Low);
        let ls = [lab("other", OutputLevel::Internal)];
        let allow = r#"{"effect":"allow","match":{"tool":"t","agent":"a","user":"u"},"obligations":["audit","user_confirm"]}"#;
        for d in [
            r#"{"effect":"deny"}"#,
            r#"{"effect":"deny","match":{"tool":"t"}}"#,
            r#"{"effect":"deny","match":{"label_level_from_other_origin":"internal"}}"#,
            r#"{"effect":"deny","match":{"max_risk":"low"}}"#,
        ] {
            for json in [format!("[{allow},{d}]"), format!("[{d},{allow}]")] {
                let p = Pdp::from_json(&json).unwrap();
                let r = req(&c, "t", Risk::Low, &ls);
                assert_eq!(p.decide(&r), deny(), "{json}");
                assert_eq!(host_pep(&p, &r), Err(Denied), "{json}");
                assert_eq!(server_pep(&p, &r), Err(Denied), "{json}");
            }
        }
    }

    /// The doc of `demo_policy` says its rule list starts with an allow-all rule.
    #[test]
    fn demo_policy_first_rule_is_allow_all() {
        let p = Pdp::demo_policy();
        assert_eq!(
            p.rules.first(),
            Some(&Rule {
                effect: Effect::Allow,
                r#match: Match::default(),
                obligations: vec![Obligation::Audit],
            })
        );
    }

    /// Because of that allow-all rule, a plain request (no foreign labels) is allowed for any
    /// tool, identity and risk: `demo_policy` is not default deny.
    #[test]
    fn demo_policy_allows_a_plain_request() {
        let p = Pdp::demo_policy();
        let own = [lab("target", OutputLevel::Secret)];
        let public = [lab("other", OutputLevel::Public)];
        for risk in RISKS {
            for (agent, user, tool) in [("a", "u", "t"), ("", "", ""), ("x", "y", "rm -rf")] {
                let c = ctx(agent, user, risk);
                for labels in [&[][..], &own[..], &public[..]] {
                    let r = req(&c, tool, risk, labels);
                    assert_eq!(
                        p.decide(&r),
                        Decision {
                            effect: Effect::Allow,
                            obligations: vec![Obligation::Audit],
                        },
                        "{tool:?} {risk:?} {labels:?}"
                    );
                }
            }
        }
    }

    /// With the allow-all rule removed, the rest of `demo_policy` is default deny again for a
    /// plain request: the allow comes only from that first rule.
    #[test]
    fn demo_policy_without_its_first_rule_denies_a_plain_request() {
        let mut rules = Pdp::demo_policy().rules;
        rules.remove(0);
        let p = Pdp::new(rules);
        let c = ctx("a", "u", Risk::Low);
        assert_eq!(p.decide(&req(&c, "t", Risk::Low, &[])), deny());
        // Deny still overrides the remaining internal allow for foreign secret data.
        let sec = [lab("other", OutputLevel::Secret)];
        assert_eq!(p.decide(&req(&c, "t", Risk::Low, &sec)), deny());
    }
}
