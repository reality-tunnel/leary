use std::sync::{Arc, Mutex};

use psychoscript::{
    Args, HostCtx, HostError, HostFunction, HostResult, HostValue, Runtime, Translate,
    TranslateFunctions, TranslatePromises, Val,
};
use serde_json::{Value, json};

use super::session::{classify_diagnostic, make_runtime};
use super::{VmError, VmLimits, VmTurn};
use crate::labels::{EnforceError, LabelPolicy, SinkMode};

const MAX_PREPARE_DEPTH: usize = 128;
const MAX_PREPARE_PROMISES: usize = 64;

pub(super) struct LabelBridge {
    inbound: Option<HostValue>,
    expect_outbound: bool,
    outbound: Option<Result<VmTurn, VmError>>,
    preflight_err: Option<VmError>,
}

pub(super) fn make_labeled_runtime(
    limits: &VmLimits,
    policy: Arc<LabelPolicy>,
    bridge: Arc<Mutex<LabelBridge>>,
) -> Runtime {
    let hook_policy = Arc::clone(&policy);
    let max_output_bytes = limits.max_output_bytes;
    let max_heap_bytes = usize::try_from(limits.max_heap_bytes).unwrap_or(usize::MAX);
    make_runtime(limits)
        .translate(Translate {
            functions: TranslateFunctions::Drop,
            promises: TranslatePromises::Error,
        })
        .labels(move |decision| hook_policy.check_decision(decision))
        .globals(move |_run| {
            let bridge_in = Arc::clone(&bridge);
            let take_in = HostFunction::new(move |args, _call| -> HostResult {
                if !args.is_empty() {
                    return Err(HostError::new("invalid bridge call").into());
                }
                let Ok(mut guard) = bridge_in.lock() else {
                    return Err(HostError::new("bridge lock failed").into());
                };
                guard
                    .inbound
                    .take()
                    .ok_or_else(|| HostError::new("bridge input not armed").into())
            });
            let bridge_prep = Arc::clone(&bridge);
            let policy_prep = Arc::clone(&policy);
            let prepare_turn = HostFunction::direct(move |ctx, args| {
                prepare_turn_direct(
                    ctx,
                    args,
                    &policy_prep,
                    &bridge_prep,
                    max_output_bytes,
                    max_heap_bytes,
                )
            });
            let arr_push = HostFunction::direct(arr_push_direct);
            let bridge_out = Arc::clone(&bridge);
            let policy_out = Arc::clone(&policy);
            let emit_turn = HostFunction::new(move |args, _call| -> HostResult {
                let Ok(mut guard) = bridge_out.lock() else {
                    return Err(HostError::new("bridge lock failed").into());
                };
                if !guard.expect_outbound || guard.outbound.is_some() {
                    return Err(HostError::new("bridge output not armed").into());
                }
                guard.outbound = Some(decode_labeled_turn(&args, &policy_out, max_output_bytes));
                Ok(HostValue::Null)
            });
            [
                ("__leary_take_in", HostValue::from(take_in)),
                ("__leary_prepare_turn", HostValue::from(prepare_turn)),
                ("__leary_arr_push", HostValue::from(arr_push)),
                ("__leary_emit_turn", HostValue::from(emit_turn)),
            ]
        })
}

fn arr_push_direct<'a>(ctx: &mut HostCtx<'a>, args: Args<'a>) -> Result<Val<'a>, Val<'a>> {
    let this = args.this();
    if !ctx.is_array(this) {
        return Err(ctx.type_error("cannot modify array"));
    }
    let own_labels = ctx.labels(this);
    if args.is_empty() {
        if ctx.is_frozen(this) {
            return Err(ctx.type_error("cannot modify array"));
        }
        return match ctx.array_len(this) {
            Some(n) => {
                let v = Val::num(n as f64);
                Ok(match own_labels {
                    Some(lbls) => ctx.label(v, &lbls),
                    None => v,
                })
            }
            None => ctx.get(this, "length"),
        };
    }
    for i in 0..args.len() {
        match ctx.array_push(this, args.get(i)) {
            Ok(_) => {}
            Err(_) if ctx.is_fatal() => return Err(Val::undefined()),
            Err(_) => return Err(ctx.type_error("cannot modify array")),
        }
    }
    match ctx.array_len(this) {
        Some(n) => {
            let v = Val::num(n as f64);
            Ok(match own_labels {
                Some(lbls) => ctx.label(v, &lbls),
                None => v,
            })
        }
        None => ctx.get(this, "length"),
    }
}

pub(super) fn new_label_bridge() -> Arc<Mutex<LabelBridge>> {
    Arc::new(Mutex::new(LabelBridge {
        inbound: None,
        expect_outbound: false,
        outbound: None,
        preflight_err: None,
    }))
}

struct PrepareState<'p, 'a> {
    policy: &'p LabelPolicy,
    bridge: &'p Arc<Mutex<LabelBridge>>,
    get_proto: Val<'a>,
    obj_proto_id: Option<u64>,
    object_create: Val<'a>,
    classify: Val<'a>,
    find_prop: Val<'a>,
    to_str: Val<'a>,
    set_values: Val<'a>,
    map_entries: Val<'a>,
    new_map: Val<'a>,
    headers_entries: Val<'a>,
    params_entries: Val<'a>,
    map_has: Val<'a>,
    map_get: Val<'a>,
    resolved: Val<'a>,
    batch: Val<'a>,
    kind_cache: std::collections::HashMap<u64, u8>,
    seen_batch: std::collections::HashSet<u64>,
    ancestors: Vec<u64>,
    nodes_left: usize,
    unlabeled_bytes_left: usize,
    raw_bytes_left: usize,
}

impl<'p, 'a> PrepareState<'p, 'a> {
    fn fail_preflight(&self, ctx: &mut HostCtx<'a>, err: VmError) -> Val<'a> {
        let msg = err.to_string();
        if let Ok(mut guard) = self.bridge.lock()
            && guard.preflight_err.is_none()
        {
            guard.preflight_err = Some(err);
        }
        ctx.error(&msg)
    }

    fn charge_node(&mut self, ctx: &mut HostCtx<'a>) -> Result<(), Val<'a>> {
        if self.nodes_left == 0 {
            return Err(self.fail_preflight(
                ctx,
                VmError::Limit("workflow output exceeded size limit".to_owned()),
            ));
        }
        self.nodes_left -= 1;
        Ok(())
    }

    fn charge_bytes(
        &mut self,
        ctx: &mut HostCtx<'a>,
        raw_len: usize,
        charge_unlabeled: bool,
    ) -> Result<(), Val<'a>> {
        if raw_len > self.raw_bytes_left {
            return Err(self.fail_preflight(
                ctx,
                VmError::Limit("workflow output exceeded size limit".to_owned()),
            ));
        }
        self.raw_bytes_left -= raw_len;
        if charge_unlabeled {
            if raw_len > self.unlabeled_bytes_left {
                return Err(self.fail_preflight(
                    ctx,
                    VmError::Limit("workflow output exceeded size limit".to_owned()),
                ));
            }
            self.unlabeled_bytes_left -= raw_len;
        }
        Ok(())
    }

    fn make_null_obj(&self, ctx: &mut HostCtx<'a>) -> Result<Val<'a>, Val<'a>> {
        ctx.call(self.object_create, Val::undefined(), &[Val::null()])
    }

    fn define_prop(
        &self,
        ctx: &mut HostCtx<'a>,
        obj: Val<'a>,
        key: &str,
        val: Val<'a>,
    ) -> Result<(), Val<'a>> {
        // `obj` is created via `Object.create(null)`, so it has no prototype chain and cannot
        // invoke any inherited prototype setters.
        ctx.set(obj, key, val)
    }

    fn read_error_text(
        &mut self,
        ctx: &mut HostCtx<'a>,
        v: Val<'a>,
        plain: Val<'a>,
        own_labels: Option<&psychoscript::Labels>,
        prop: &str,
        default_text: &str,
    ) -> Result<Val<'a>, Val<'a>> {
        let deny_cf = own_labels.is_some_and(|l| !self.policy.allows_control_flow(l));
        let prop_val = ctx.string(prop);
        let desc = ctx.call(self.find_prop, Val::undefined(), &[plain, prop_val])?;
        let raw = if desc.is_null() {
            Val::undefined()
        } else {
            let tag = ctx.get_index(desc, 0)?.as_f64().unwrap_or(0.0) as u8;
            if tag == 1 && deny_cf {
                return Err(self.fail_preflight(
                    ctx,
                    VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                ));
            }
            let got = ctx.get(v, prop)?;
            if tag == 1 {
                self.kind_cache.clear();
            }
            got
        };

        if raw.is_undefined() {
            self.charge_bytes(
                ctx,
                default_text.len().saturating_add(2),
                own_labels.is_none() && ctx.labels(raw).is_none(),
            )?;
            let s = ctx.string(default_text);
            return Ok(match ctx.labels(raw) {
                Some(lbls) => ctx.label(s, &lbls),
                None => s,
            });
        }

        if let Some(len) = ctx.with_str(raw, str::len) {
            self.charge_bytes(
                ctx,
                len.saturating_add(2),
                own_labels.is_none() && ctx.labels(raw).is_none(),
            )?;
            return Ok(raw);
        }

        let mut combined = own_labels.cloned().unwrap_or_default();
        if let Some(rl) = ctx.labels(raw) {
            combined = combined.union(&rl);
        }
        if ctx.object_id(raw).is_some()
            && !combined.is_empty()
            && !self.policy.allows_control_flow(&combined)
        {
            return Err(self.fail_preflight(
                ctx,
                VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
            ));
        }
        let coerced = ctx.call(self.to_str, Val::undefined(), &[raw])?;
        if ctx.object_id(raw).is_some() {
            self.kind_cache.clear();
        }
        let len = ctx.with_str(coerced, str::len).unwrap_or(0);
        self.charge_bytes(ctx, len.saturating_add(2), combined.is_empty())?;
        Ok(if combined.is_empty() {
            coerced
        } else {
            ctx.label(coerced, &combined)
        })
    }

    fn prepare(
        &mut self,
        ctx: &mut HostCtx<'a>,
        v: Val<'a>,
        key: &str,
        allow_promise: bool,
        allow_to_json: bool,
        depth: usize,
    ) -> Result<Val<'a>, Val<'a>> {
        if ctx.is_fatal() {
            return Err(Val::undefined());
        }
        if depth > MAX_PREPARE_DEPTH {
            return Err(self.fail_preflight(
                ctx,
                VmError::Runtime("workflow output exceeded nesting depth".to_owned()),
            ));
        }
        self.charge_node(ctx)?;

        if ctx.bytes(v).is_some() {
            return Err(ctx.type_error("typed arrays cannot cross workflow boundary"));
        }

        if let Some(len) = ctx.with_str(v, str::len) {
            self.charge_bytes(ctx, len.saturating_add(2), ctx.labels(v).is_none())?;
            return Ok(v);
        }

        let Some(id) = ctx.object_id(v) else {
            self.charge_bytes(ctx, 1, ctx.labels(v).is_none())?;
            return Ok(v);
        };
        let own_labels = ctx.labels(v);
        if ctx.type_of(v) == "function" {
            return Ok(match own_labels {
                Some(lbls) => ctx.label(Val::undefined(), &lbls),
                None => Val::undefined(),
            });
        }
        if self.ancestors.contains(&id) {
            return Err(ctx.type_error("Converting circular structure to JSON."));
        }

        let plain = ctx.unlabel(v);
        let is_arr = ctx.is_array(v);
        let kind = if is_arr {
            0
        } else if let Some(&cached) = self.kind_cache.get(&id) {
            cached
        } else {
            let proto = ctx.call(self.get_proto, Val::undefined(), &[plain])?;
            let k = if proto.is_null() || ctx.object_id(proto) == self.obj_proto_id {
                0
            } else {
                ctx.call(self.classify, Val::undefined(), &[plain])?
                    .as_f64()
                    .unwrap_or(0.0) as u8
            };
            self.kind_cache.insert(id, k);
            k
        };

        // Resolve nested Promises before checking toJSON (matches plain psychoscript); a Promise
        // returned by toJSON is not awaited and serializes as `{}`.
        if kind == 3 {
            if !allow_promise {
                let empty = self.make_null_obj(ctx)?;
                return Ok(match own_labels {
                    Some(lbls) => ctx.label(empty, &lbls),
                    None => empty,
                });
            }
            let has = ctx.call(self.map_has, Val::undefined(), &[self.resolved, plain])?;
            if has.as_bool() == Some(true) {
                let mut resolved_val =
                    ctx.call(self.map_get, Val::undefined(), &[self.resolved, plain])?;
                if let Some(lbls) = own_labels {
                    resolved_val = ctx.label(resolved_val, &lbls);
                }
                self.ancestors.push(id);
                let res = self.prepare(ctx, resolved_val, key, true, true, depth + 1);
                self.ancestors.pop();
                return res;
            }
            if self.seen_batch.insert(id) {
                if self.seen_batch.len() > MAX_PREPARE_PROMISES {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                ctx.array_push(self.batch, plain)?;
            }
            // Keep the unresolved Promise in place so the next round traverses detached output.
            return Ok(v);
        }

        if allow_to_json {
            let deny_cf = own_labels
                .as_ref()
                .is_some_and(|l| !self.policy.allows_control_flow(l));
            let to_json = if deny_cf {
                let prop_k = ctx.string("toJSON");
                let desc = ctx.call(self.find_prop, Val::undefined(), &[plain, prop_k])?;
                if desc.is_null() {
                    Val::undefined()
                } else {
                    let tag = ctx.get_index(desc, 0)?.as_f64().unwrap_or(0.0) as u8;
                    let val = ctx.get_index(desc, 1)?;
                    if tag == 1 || ctx.type_of(val) == "function" {
                        return Err(self.fail_preflight(
                            ctx,
                            VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                        ));
                    }
                    Val::undefined()
                }
            } else {
                ctx.get(v, "toJSON")?
            };
            if ctx.type_of(to_json) == "function" {
                let mut combined = own_labels.unwrap_or_default();
                if let Some(fn_labels) = ctx.labels(to_json) {
                    combined = combined.union(&fn_labels);
                }
                if !combined.is_empty() && !self.policy.allows_control_flow(&combined) {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                    ));
                }
                let key_val = ctx.string(key);
                let mut replaced = ctx.call(to_json, v, &[key_val])?;
                self.kind_cache.clear();
                if !combined.is_empty() {
                    replaced = ctx.label(replaced, &combined);
                }
                if ctx.object_id(replaced) == Some(id) {
                    return self.prepare(ctx, replaced, key, false, false, depth);
                }
                self.ancestors.push(id);
                let res = self.prepare(ctx, replaced, key, false, false, depth + 1);
                self.ancestors.pop();
                return res;
            }
        }

        if is_arr {
            let len = match ctx.array_len(v) {
                Some(n) => n,
                None => ctx.get(v, "length")?.as_f64().unwrap_or(0.0) as usize,
            };
            if len > self.nodes_left {
                return Err(self.fail_preflight(
                    ctx,
                    VmError::Limit("workflow output exceeded size limit".to_owned()),
                ));
            }
            self.charge_bytes(
                ctx,
                2usize.saturating_add(len.saturating_sub(1)),
                own_labels.is_none(),
            )?;
            let deny_cf = own_labels
                .as_ref()
                .is_some_and(|l| !self.policy.allows_control_flow(l));
            self.ancestors.push(id);
            let mut items = Vec::with_capacity(len.min(4096));
            for i in 0..len {
                let idx_key = i.to_string();
                if deny_cf {
                    let k_val = ctx.string(&idx_key);
                    let desc = match ctx.call(self.find_prop, Val::undefined(), &[plain, k_val]) {
                        Ok(d) => d,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    if !desc.is_null() {
                        let tag = ctx
                            .get_index(desc, 0)
                            .ok()
                            .and_then(Val::as_f64)
                            .unwrap_or(0.0) as u8;
                        if tag == 1 {
                            self.ancestors.pop();
                            return Err(self.fail_preflight(
                                ctx,
                                VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                            ));
                        }
                    }
                }
                let elem = match ctx.get_index(v, i as u32) {
                    Ok(e) => e,
                    Err(err) => {
                        self.ancestors.pop();
                        return Err(err);
                    }
                };
                let prepared = match self.prepare(ctx, elem, &idx_key, true, true, depth + 1) {
                    Ok(p) => p,
                    Err(err) => {
                        self.ancestors.pop();
                        return Err(err);
                    }
                };
                items.push(prepared);
            }
            self.ancestors.pop();
            let out = ctx.array(&items);
            return Ok(match own_labels {
                Some(lbls) => ctx.label(out, &lbls),
                None => out,
            });
        }

        match kind {
            // Set -> JSON array matching plain mode
            1 => {
                if let Some(ref lbls) = own_labels
                    && !self.policy.allows_control_flow(lbls)
                {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                    ));
                }
                let max_items = Val::num(self.nodes_left as f64);
                let items = ctx.call(self.set_values, Val::undefined(), &[v, max_items])?;
                if items.is_null() {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                let len = ctx.array_len(items).unwrap_or(0);
                self.charge_bytes(
                    ctx,
                    2usize.saturating_add(len.saturating_sub(1)),
                    own_labels.is_none(),
                )?;
                self.ancestors.push(id);
                let mut out_items = Vec::with_capacity(len.min(4096));
                for i in 0..len {
                    let elem = match ctx.get_index(items, i as u32) {
                        Ok(e) => e,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let idx_key = i.to_string();
                    let prepared = match self.prepare(ctx, elem, &idx_key, true, true, depth + 1) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    out_items.push(prepared);
                }
                self.ancestors.pop();
                let out = ctx.array(&out_items);
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // Map -> rebuild clean Map from prepared entries so pre-toJSON graphs cannot reach to_host
            2 => {
                if let Some(ref lbls) = own_labels
                    && !self.policy.allows_control_flow(lbls)
                {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::LabelPolicy("workflow blocked by label policy".to_owned()),
                    ));
                }
                let max_items = Val::num(self.nodes_left as f64);
                let entries = ctx.call(self.map_entries, Val::undefined(), &[v, max_items])?;
                if entries.is_null() {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                let len = ctx.array_len(entries).unwrap_or(0);
                let mut pair_vals = Vec::with_capacity(len.min(4096));
                self.ancestors.push(id);
                for i in 0..len {
                    let pair = match ctx.get_index(entries, i as u32) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let k = match ctx.get_index(pair, 0) {
                        Ok(k) => k,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let val = match ctx.get_index(pair, 1) {
                        Ok(val) => val,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let pk = match self.prepare(ctx, k, "", true, true, depth + 1) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    let pv = match self.prepare(ctx, val, "", true, true, depth + 1) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    pair_vals.push(ctx.array(&[pk, pv]));
                }
                self.ancestors.pop();
                let prepared_pairs = ctx.array(&pair_vals);
                let clean = ctx.call(self.new_map, Val::undefined(), &[prepared_pairs])?;
                Ok(match own_labels {
                    Some(lbls) => ctx.label(clean, &lbls),
                    None => clean,
                })
            }
            // Error -> materialize detached null-proto object with stringified name/message and own
            // enumerable properties (prevents Error.prototype setters and to_host toString() traps).
            4 => {
                self.charge_bytes(ctx, 2, own_labels.is_none())?;
                self.ancestors.push(id);
                let build_res = (|| -> Result<Val<'a>, Val<'a>> {
                    let pname =
                        self.read_error_text(ctx, v, plain, own_labels.as_ref(), "name", "Error")?;
                    let pmsg =
                        self.read_error_text(ctx, v, plain, own_labels.as_ref(), "message", "")?;
                    let mut own_entries: Vec<(String, Val<'a>)> = Vec::new();
                    let mut overflow = false;
                    let collect_res = ctx.for_each_own(v, |k, val| {
                        if matches!(k, "name" | "message" | "stack" | "__proto__") {
                            return Ok(());
                        }
                        if self.nodes_left == 0 {
                            overflow = true;
                            return Err(Val::undefined());
                        }
                        self.nodes_left -= 1;
                        own_entries.push((k.to_owned(), val));
                        Ok(())
                    });
                    if overflow {
                        return Err(self.fail_preflight(
                            ctx,
                            VmError::Limit("workflow output exceeded size limit".to_owned()),
                        ));
                    }
                    collect_res?;
                    let out = self.make_null_obj(ctx)?;
                    self.define_prop(ctx, out, "name", pname)?;
                    self.define_prop(ctx, out, "message", pmsg)?;
                    for (k, val) in own_entries {
                        if ctx.labels(val).is_none()
                            && (val.is_undefined() || ctx.type_of(val) == "function")
                        {
                            continue;
                        }
                        self.charge_bytes(ctx, k.len().saturating_add(4), own_labels.is_none())?;
                        let pval = self.prepare(ctx, val, &k, true, true, depth + 1)?;
                        self.define_prop(ctx, out, &k, pval)?;
                    }
                    Ok(out)
                })();
                self.ancestors.pop();
                let out = build_res?;
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // Headers -> materialize detached null-proto object matching plain psychoscript
            // (including Set-Cookie last-write-wins via Headers.prototype.forEach).
            5 => {
                let max_items = Val::num(self.nodes_left as f64);
                let entries =
                    ctx.call(self.headers_entries, Val::undefined(), &[plain, max_items])?;
                if entries.is_null() {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                let len = ctx.array_len(entries).unwrap_or(0);
                self.nodes_left = self.nodes_left.saturating_sub(len);
                let charge_unlabeled = own_labels.is_none();
                self.charge_bytes(ctx, 2, charge_unlabeled)?;
                let out = self.make_null_obj(ctx)?;
                for i in 0..len {
                    let pair = ctx.get_index(entries, i as u32)?;
                    let k = ctx.get_index(pair, 0)?;
                    let val = ctx.get_index(pair, 1)?;
                    let k_str = ctx
                        .text(k)
                        .map(std::borrow::Cow::into_owned)
                        .unwrap_or_default();
                    let vlen = ctx.with_str(val, str::len).unwrap_or(0);
                    self.charge_bytes(
                        ctx,
                        k_str.len().saturating_add(vlen).saturating_add(6),
                        charge_unlabeled,
                    )?;
                    self.define_prop(ctx, out, &k_str, val)?;
                }
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // URLSearchParams -> materialize detached form-urlencoded string matching plain mode.
            6 => {
                let max_items = Val::num(self.nodes_left as f64);
                let entries =
                    ctx.call(self.params_entries, Val::undefined(), &[plain, max_items])?;
                if entries.is_null() {
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                let len = ctx.array_len(entries).unwrap_or(0);
                self.nodes_left = self.nodes_left.saturating_sub(len);
                let charge_unlabeled = own_labels.is_none();
                let mut encoded = String::new();
                for i in 0..len {
                    let pair = ctx.get_index(entries, i as u32)?;
                    let k = ctx.get_index(pair, 0)?;
                    let val = ctx.get_index(pair, 1)?;
                    if i > 0 {
                        encoded.push('&');
                    }
                    let k_str = ctx.text(k).unwrap_or_default();
                    let v_str = ctx.text(val).unwrap_or_default();
                    crate::labels::form_urlencode(&mut encoded, &k_str);
                    encoded.push('=');
                    crate::labels::form_urlencode(&mut encoded, &v_str);
                    if encoded.len() > self.raw_bytes_left {
                        return Err(self.fail_preflight(
                            ctx,
                            VmError::Limit("workflow output exceeded size limit".to_owned()),
                        ));
                    }
                }
                self.charge_bytes(ctx, encoded.len().saturating_add(2), charge_unlabeled)?;
                let out = ctx.string(&encoded);
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // RegExp serializes as `{}` in plain mode and convert_unlabeled_leaf; avoid copying huge source.
            7 => {
                self.charge_bytes(ctx, 2, own_labels.is_none())?;
                let out = self.make_null_obj(ctx)?;
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
            // Plain object / class instance -> materialize detached null-proto object via $defProp.
            _ => {
                self.charge_bytes(ctx, 2, own_labels.is_none())?;
                self.ancestors.push(id);
                let mut entries: Vec<(String, Val<'a>)> = Vec::new();
                let mut overflow = false;
                let collect_res = ctx.for_each_own(v, |k, val| {
                    if k == "__proto__" {
                        return Ok(());
                    }
                    if self.nodes_left == 0 {
                        overflow = true;
                        return Err(Val::undefined());
                    }
                    self.nodes_left -= 1;
                    entries.push((k.to_owned(), val));
                    Ok(())
                });
                if overflow {
                    self.ancestors.pop();
                    return Err(self.fail_preflight(
                        ctx,
                        VmError::Limit("workflow output exceeded size limit".to_owned()),
                    ));
                }
                if let Err(err) = collect_res {
                    self.ancestors.pop();
                    return Err(err);
                }
                let out = match self.make_null_obj(ctx) {
                    Ok(o) => o,
                    Err(err) => {
                        self.ancestors.pop();
                        return Err(err);
                    }
                };
                for (i, (k, val)) in entries.into_iter().enumerate() {
                    if ctx.labels(val).is_none()
                        && (val.is_undefined() || ctx.type_of(val) == "function")
                    {
                        continue;
                    }
                    let key_cost = k.len().saturating_add(if i > 0 { 4 } else { 3 });
                    if let Err(err) = self.charge_bytes(ctx, key_cost, own_labels.is_none()) {
                        self.ancestors.pop();
                        return Err(err);
                    }
                    let prepared = match self.prepare(ctx, val, &k, true, true, depth + 1) {
                        Ok(p) => p,
                        Err(err) => {
                            self.ancestors.pop();
                            return Err(err);
                        }
                    };
                    if let Err(err) = self.define_prop(ctx, out, &k, prepared) {
                        self.ancestors.pop();
                        return Err(err);
                    }
                }
                self.ancestors.pop();
                Ok(match own_labels {
                    Some(lbls) => ctx.label(out, &lbls),
                    None => out,
                })
            }
        }
    }
}

fn prepare_turn_direct<'a>(
    ctx: &mut HostCtx<'a>,
    args: Args<'a>,
    policy: &LabelPolicy,
    bridge: &Arc<Mutex<LabelBridge>>,
    max_output_bytes: usize,
    max_heap_bytes: usize,
) -> Result<Val<'a>, Val<'a>> {
    let armed = bridge.lock().is_ok_and(|g| g.expect_outbound);
    if !armed {
        return Err(ctx.error("bridge output not armed"));
    }
    let val = args.get(0);
    let helpers = args.get(1);
    let resolved = args.get(2);
    let batch = args.get(3);
    let get_proto = ctx.get(helpers, "getProto")?;
    let obj_proto = ctx.get(helpers, "objProto")?;
    let obj_proto_id = ctx.object_id(obj_proto);
    let object_create = ctx.get(helpers, "create")?;
    let classify = ctx.get(helpers, "classify")?;
    let find_prop = ctx.get(helpers, "findProp")?;
    let to_str = ctx.get(helpers, "toStr")?;
    let set_values = ctx.get(helpers, "setValues")?;
    let map_entries = ctx.get(helpers, "mapEntries")?;
    let new_map = ctx.get(helpers, "newMap")?;
    let headers_entries = ctx.get(helpers, "headersEntries")?;
    let params_entries = ctx.get(helpers, "paramsEntries")?;
    let map_has = ctx.get(helpers, "mapHas")?;
    let map_get = ctx.get(helpers, "mapGet")?;

    let nodes_left = max_output_bytes.clamp(512, 1_000_000);
    let raw_bytes_left = max_output_bytes
        .saturating_mul(8)
        .max(512 * 1024)
        .min(max_heap_bytes);

    let mut state = PrepareState {
        policy,
        bridge,
        get_proto,
        obj_proto_id,
        object_create,
        classify,
        find_prop,
        to_str,
        set_values,
        map_entries,
        new_map,
        headers_entries,
        params_entries,
        map_has,
        map_get,
        resolved,
        batch,
        kind_cache: std::collections::HashMap::new(),
        seen_batch: std::collections::HashSet::new(),
        ancestors: Vec::new(),
        nodes_left,
        unlabeled_bytes_left: max_output_bytes,
        raw_bytes_left,
    };
    state.prepare(ctx, val, "", true, true, 0)
}

pub(super) fn arm_bridge(
    bridge: &Arc<Mutex<LabelBridge>>,
    inbound: Option<HostValue>,
) -> Result<(), VmError> {
    let mut guard = bridge
        .lock()
        .map_err(|_| VmError::Runtime("label bridge lock failed".to_owned()))?;
    guard.inbound = inbound;
    guard.expect_outbound = true;
    guard.outbound = None;
    guard.preflight_err = None;
    Ok(())
}

pub(super) fn finish_labeled_call(
    bridge: &Arc<Mutex<LabelBridge>>,
    outcome: psychoscript::Outcome,
) -> Result<VmTurn, VmError> {
    let (outbound, preflight_err) = {
        let mut guard = bridge
            .lock()
            .map_err(|_| VmError::Runtime("label bridge lock failed".to_owned()))?;
        guard.inbound = None;
        guard.expect_outbound = false;
        (guard.outbound.take(), guard.preflight_err.take())
    };
    if let Some(err) = preflight_err {
        return Err(err);
    }
    if outcome.truncated {
        return Err(VmError::Limit(
            "workflow output exceeded size limit".to_owned(),
        ));
    }
    if let Err(diag) = outcome.result {
        return Err(classify_diagnostic(&diag, false));
    }
    outbound.unwrap_or_else(|| {
        Err(VmError::Runtime(
            "workflow turn missing bridge output".to_owned(),
        ))
    })
}

fn map_enforce(err: EnforceError, denied_msg: &str) -> VmError {
    match err {
        EnforceError::Denied => VmError::LabelPolicy(denied_msg.to_owned()),
        EnforceError::SizeLimit => VmError::Limit("workflow output exceeded size limit".to_owned()),
        EnforceError::DepthLimit => {
            VmError::Runtime("workflow output exceeded nesting depth".to_owned())
        }
        EnforceError::InvalidValue => VmError::Runtime("invalid workflow yield payload".to_owned()),
    }
}

fn check_turn_size(turn: VmTurn, max_output_bytes: usize) -> Result<VmTurn, VmError> {
    let len = serde_json::to_vec(&turn)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if len > max_output_bytes {
        return Err(VmError::Limit(
            "workflow output exceeded size limit".to_owned(),
        ));
    }
    Ok(turn)
}

fn decode_labeled_turn(
    args: &[HostValue],
    policy: &LabelPolicy,
    max_output_bytes: usize,
) -> Result<VmTurn, VmError> {
    let Some(HostValue::String(status_s)) = args.first() else {
        return Err(VmError::Runtime(
            "invalid workflow yield payload".to_owned(),
        ));
    };
    let status = status_s.as_str().unwrap_or("");
    let arg1 = args.get(1).unwrap_or(&HostValue::Undefined);
    let arg2 = args.get(2).unwrap_or(&HostValue::Undefined);
    match status {
        "done" => {
            let value = policy
                .enforce_host_value(arg1, SinkMode::ToolReturn, max_output_bytes)
                .map_err(|e| map_enforce(e, "workflow output blocked by label policy"))?;
            check_turn_size(VmTurn::Done { value }, max_output_bytes)
        }
        "error" => {
            let value = policy
                .enforce_host_value(arg1, SinkMode::ToolReturn, max_output_bytes)
                .map_err(|e| map_enforce(e, "workflow output blocked by label policy"))?;
            let message = match value {
                Value::String(s) if !s.is_empty() => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Object(map) => map
                    .get("message")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map_or_else(|| "workflow error".to_owned(), str::to_owned),
                _ => "workflow error".to_owned(),
            };
            check_turn_size(VmTurn::Error { message }, max_output_bytes)
        }
        "call" => {
            let name_val = policy
                .enforce_host_value(arg1, SinkMode::Identifier, max_output_bytes)
                .map_err(|e| map_enforce(e, "capability call blocked by label policy"))?;
            let Some(name) = name_val.as_str().map(str::to_owned) else {
                return Err(VmError::Runtime(
                    "invalid workflow yield payload".to_owned(),
                ));
            };
            let accepts = policy.capability_accepts(&name);
            let args = if matches!(arg2, HostValue::Undefined) {
                json!({})
            } else {
                policy
                    .enforce_host_value(
                        arg2,
                        SinkMode::CapabilityCall { accepts },
                        max_output_bytes,
                    )
                    .map_err(|e| map_enforce(e, "capability call blocked by label policy"))?
            };
            check_turn_size(VmTurn::Call { name, args }, max_output_bytes)
        }
        "elicit" => {
            let msg_val = policy
                .enforce_host_value(arg1, SinkMode::ElicitMessage, max_output_bytes)
                .map_err(|e| map_enforce(e, "elicitation blocked by label policy"))?;
            let Some(message) = msg_val.as_str().map(str::to_owned) else {
                return Err(VmError::Runtime(
                    "invalid workflow yield payload".to_owned(),
                ));
            };
            let requested_schema = policy
                .enforce_host_value(arg2, SinkMode::ElicitSchema, max_output_bytes)
                .map_err(|e| map_enforce(e, "elicitation blocked by label policy"))?;
            check_turn_size(
                VmTurn::Elicit {
                    message,
                    requested_schema,
                },
                max_output_bytes,
            )
        }
        "emit_event" => {
            let name_val = policy
                .enforce_host_value(arg1, SinkMode::Identifier, max_output_bytes)
                .map_err(|e| map_enforce(e, "event emission blocked by label policy"))?;
            let Some(event_name) = name_val.as_str().map(str::to_owned) else {
                return Err(VmError::Runtime(
                    "invalid workflow yield payload".to_owned(),
                ));
            };
            let payload = if matches!(arg2, HostValue::Undefined) {
                json!({})
            } else {
                policy
                    .enforce_emit_event_payload(&event_name, arg2, max_output_bytes)
                    .map_err(|e| map_enforce(e, "event emission blocked by label policy"))?
            };
            check_turn_size(
                VmTurn::EmitEvent {
                    event_name,
                    payload,
                },
                max_output_bytes,
            )
        }
        "wait_event" => {
            let name_val = policy
                .enforce_host_value(arg1, SinkMode::Identifier, max_output_bytes)
                .map_err(|e| map_enforce(e, "event wait blocked by label policy"))?;
            let Some(event_name) = name_val.as_str().map(str::to_owned) else {
                return Err(VmError::Runtime(
                    "invalid workflow yield payload".to_owned(),
                ));
            };
            let accepts = policy.event_accepts(&event_name);
            let filter = if matches!(arg2, HostValue::Undefined | HostValue::Null) {
                None
            } else {
                Some(
                    policy
                        .enforce_host_value(
                            arg2,
                            SinkMode::WaitEventFilter { accepts },
                            max_output_bytes,
                        )
                        .map_err(|e| map_enforce(e, "event wait blocked by label policy"))?,
                )
            };
            check_turn_size(VmTurn::WaitEvent { event_name, filter }, max_output_bytes)
        }
        _ => Err(VmError::Runtime(
            "invalid workflow yield payload".to_owned(),
        )),
    }
}
