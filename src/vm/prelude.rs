pub(super) const HARNESS_PRELUDE: &str = "const __leary_boot = (function() { \
const $create = Object.create; \
const $freeze = Object.freeze; \
const $Promise = Promise; \
const $resolve = $Promise.resolve.bind($Promise); \
const $reject = $Promise.reject.bind($Promise); \
const $then = $Promise.prototype.then; \
const $call = Function.prototype.call.bind(Function.prototype.call); \
const $Error = Error; \
const $String = String; \
$freeze($Promise.prototype); \
function mkError(message) { const o = $create(null); o.status = \"error\"; o.message = message; return o; } \
function errMsg(err) { try { return $String(err && err.message ? err.message : err); } catch { return \"workflow error\"; } } \
function makeTurn(status, payload) { \
const o = $create(null); \
o.status = status; \
if (status === \"call\") { o.name = payload.name; o.args = payload.args; } \
else if (status === \"elicit\") { o.message = payload.message; o.requestedSchema = payload.requestedSchema; } \
else if (status === \"wait_event\") { o.eventName = payload.eventName; o.filter = payload.filter; } \
else if (status === \"emit_event\") { o.eventName = payload.eventName; o.payload = payload.payload; } \
return o; \
} \
return function(factory) { \
let pending = null; \
let outcome = null; \
function pause(status, payload) { \
if (pending !== null) { return $reject(new $Error(\"concurrent leary operations are not supported\")); } \
return new $Promise((resolve, reject) => { const p = $create(null); p.status = status; p.payload = payload; p.resolve = resolve; p.reject = reject; pending = p; }); \
} \
const ctx = $create(null); \
ctx.call = function(name, args) { const p = $create(null); p.name = name; p.args = args === undefined ? $create(null) : args; return pause(\"call\", p); }; \
ctx.elicit = function(message, requestedSchema) { const p = $create(null); p.message = message; p.requestedSchema = requestedSchema; return pause(\"elicit\", p); }; \
ctx.waitEvent = function(eventName, filter) { const p = $create(null); p.eventName = eventName; p.filter = filter === undefined ? null : filter; return pause(\"wait_event\", p); }; \
ctx.emitEvent = function(eventName, payload) { const p = $create(null); p.eventName = eventName; p.payload = payload === undefined ? $create(null) : payload; return pause(\"emit_event\", p); }; \
$freeze(ctx); \
function pollState() { \
if (outcome !== null) { return outcome; } \
if (pending !== null) { return makeTurn(pending.status, pending.payload); } \
return mkError(\"workflow stalled without settling\"); \
} \
async function drain() { \
while (pending === null && outcome === null) { await $resolve(); } \
return pollState(); \
} \
const exports = $create(null); \
exports.start = async function(input) { \
$call($then, $call($then, $resolve(), () => factory()(input, ctx)), \
(value) => { const d = $create(null); d.status = \"done\"; d.value = value === undefined ? null : value; outcome = d; }, \
(err) => { outcome = mkError(errMsg(err)); }, \
); \
return drain(); \
}; \
exports.resume = async function(ok, value) { \
const cur = pending; \
if (cur === null) { return mkError(\"workflow is not paused\"); } \
pending = null; \
if (ok) { cur.resolve(value); } else { cur.reject(new $Error($String(value))); } \
return drain(); \
}; \
return $freeze(exports); \
}; \
})(); ";

pub(super) const HARNESS_PRELUDE_LABELED: &str = "const __leary_boot = (function() { \
const $Object = Object; \
const $create = $Object.create; \
const $freeze = $Object.freeze; \
const $defineProp = $Object.defineProperty; \
const $getProto = $Object.getPrototypeOf; \
const $getOwnDesc = $Object.getOwnPropertyDescriptor; \
const $keys = $Object.keys; \
const $getOwnSymbols = $Object.getOwnPropertySymbols; \
const $assign = $Object.assign; \
const $ObjProto = $Object.prototype; \
const $propEnum = $ObjProto.propertyIsEnumerable; \
const $Promise = Promise; \
const $PromiseProto = $Promise.prototype; \
const $resolve = $Promise.resolve.bind($Promise); \
const $reject = $Promise.reject.bind($Promise); \
const $then = $PromiseProto.then; \
const $call = Function.prototype.call.bind(Function.prototype.call); \
const $apply = Function.prototype.call.bind(Function.prototype.apply); \
const $Error = Error; \
const $ErrorProto = $Error.prototype; \
const $SyntaxError = SyntaxError; \
const $RangeError = RangeError; \
const $TypeError = TypeError; \
const $String = String; \
const $StringProto = $String.prototype; \
const $normalize = $StringProto.normalize; \
const $strMatch = $StringProto.match; \
const $strSearch = $StringProto.search; \
const $strMatchAll = $StringProto.matchAll; \
const $ArrayProto = Array.prototype; \
const $arrPop = $ArrayProto.pop; \
const $arrShift = $ArrayProto.shift; \
const $arrReverse = $ArrayProto.reverse; \
const $arrUnshift = $ArrayProto.unshift; \
const $arrSplice = $ArrayProto.splice; \
const $arrFill = $ArrayProto.fill; \
const $arrCopyWithin = $ArrayProto.copyWithin; \
const $jsonParse = JSON.parse; \
const $Map = Map; \
const $MapGet = $Map.prototype.get; \
const $MapSet = $Map.prototype.set; \
const $MapHas = $Map.prototype.has; \
const $MapForEach = $Map.prototype.forEach; \
const $Set = Set; \
const $SetHas = $Set.prototype.has; \
const $SetForEach = $Set.prototype.forEach; \
const $Headers = Headers; \
const $HeadersHas = $Headers.prototype.has; \
const $HeadersForEach = $Headers.prototype.forEach; \
const $URLSearchParams = URLSearchParams; \
const $ParamsHas = $URLSearchParams.prototype.has; \
const $ParamsForEach = $URLSearchParams.prototype.forEach; \
const $RegExpProto = RegExp.prototype; \
const $LIMIT = $create(null); \
const $desc = $create(null); \
$desc.writable = true; \
$desc.enumerable = true; \
$desc.configurable = true; \
function $def(o, k, v) { $desc.value = v; $defineProp(o, k, $desc); $desc.value = undefined; } \
function $push(a, v) { $def(a, a.length, v); } \
const $takeIn = __leary_take_in; \
const $prepareTurn = __leary_prepare_turn; \
const $emitTurn = __leary_emit_turn; \
$freeze($PromiseProto); \
$Object.assign = function assign(target) { \
if (target === null || target === undefined) { return $assign(target); } \
const to = $Object(target); \
for (let i = 1; i < arguments.length; i++) { \
const src = arguments[i]; \
if (src === null || src === undefined) { continue; } \
const ks = $keys(src); \
for (let j = 0; j < ks.length; j++) { const k = ks[j]; to[k] = src[k]; } \
const syms = $getOwnSymbols(src); \
for (let j = 0; j < syms.length; j++) { const s = syms[j]; if ($call($propEnum, src, s)) { to[s] = src[s]; } } \
} \
return to; \
}; \
JSON.parse = function parse(text, reviver) { \
try { return arguments.length > 1 ? $jsonParse(text, reviver) : $jsonParse(text); } \
catch { throw arguments.length > 1 ? new $Error(\"JSON.parse failed\") : new $SyntaxError(\"invalid JSON\"); } \
}; \
$StringProto.normalize = function normalize(form) { \
try { return arguments.length > 0 ? $call($normalize, this, form) : $call($normalize, this); } \
catch { throw new $RangeError(\"invalid normalization form\"); } \
}; \
$StringProto.match = function match(re) { \
try { return arguments.length > 0 ? $call($strMatch, this, re) : $call($strMatch, this); } \
catch { throw new $SyntaxError(\"invalid regular expression\"); } \
}; \
$StringProto.search = function search(re) { \
try { return arguments.length > 0 ? $call($strSearch, this, re) : $call($strSearch, this); } \
catch { throw new $SyntaxError(\"invalid regular expression\"); } \
}; \
$StringProto.matchAll = function matchAll(re) { \
try { return arguments.length > 0 ? $call($strMatchAll, this, re) : $call($strMatchAll, this); } \
catch { throw new $TypeError(\"invalid regular expression\"); } \
}; \
$ArrayProto.pop = function pop() { \
try { return $call($arrPop, this); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.shift = function shift() { \
try { return $call($arrShift, this); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.reverse = function reverse() { \
try { return $call($arrReverse, this); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.push = __leary_arr_push; \
$ArrayProto.unshift = function unshift() { \
try { return $apply($arrUnshift, this, arguments); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.splice = function splice() { \
try { return $apply($arrSplice, this, arguments); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.fill = function fill() { \
try { return $apply($arrFill, this, arguments); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
$ArrayProto.copyWithin = function copyWithin() { \
try { return $apply($arrCopyWithin, this, arguments); } \
catch { throw new $TypeError(\"cannot modify array\"); } \
}; \
function errVal(err) { try { return err !== null && (typeof err === \"object\" || typeof err === \"function\") && \"message\" in err ? err.message : err; } catch { return \"workflow error\"; } } \
function classify(u) { \
const p = $getProto(u); \
if (p === $ObjProto || p === null) { return 0; } \
try { $call($SetHas, u, undefined); return 1; } catch {} \
try { $call($MapHas, u, undefined); return 2; } catch {} \
try { $call($HeadersHas, u, \"x\"); return 5; } catch {} \
try { $call($ParamsHas, u, \"x\"); return 6; } catch {} \
for (let q = p; q !== null; q = $getProto(q)) { \
if (q === $PromiseProto) { return 3; } \
if (q === $ErrorProto) { return 4; } \
if (q === $RegExpProto) { return 7; } \
} \
return 0; \
} \
function findProp(u, k) { \
for (let cur = u; cur !== null; cur = $getProto(cur)) { \
const d = $getOwnDesc(cur, k); \
if (d !== undefined) { \
if ($getOwnDesc(d, \"get\") !== undefined) { return [1, d.get]; } \
return [2, d.value]; \
} \
} \
return null; \
} \
const $helpers = $create(null); \
$helpers.getProto = $getProto; \
$helpers.objProto = $ObjProto; \
$helpers.create = $create; \
$helpers.toStr = $String; \
$helpers.classify = classify; \
$helpers.findProp = findProp; \
$helpers.setValues = function(v, max) { const out = []; try { $call($SetForEach, v, (x) => { if (out.length >= max) { throw $LIMIT; } $push(out, x); }); } catch (e) { if (e === $LIMIT) { return null; } throw e; } return out; }; \
$helpers.mapEntries = function(v, max) { const out = []; try { $call($MapForEach, v, (val, key) => { if (out.length >= max) { throw $LIMIT; } $push(out, [key, val]); }); } catch (e) { if (e === $LIMIT) { return null; } throw e; } return out; }; \
$helpers.newMap = function(pairs) { const m = new $Map(); for (let i = 0; i < pairs.length; i++) { $call($MapSet, m, pairs[i][0], pairs[i][1]); } return m; }; \
$helpers.headersEntries = function(v, max) { const out = []; try { $call($HeadersForEach, v, (val, key) => { if (out.length >= max) { throw $LIMIT; } $push(out, [key, val]); }); } catch (e) { if (e === $LIMIT) { return null; } throw e; } return out; }; \
$helpers.paramsEntries = function(v, max) { const out = []; try { $call($ParamsForEach, v, (val, key) => { if (out.length >= max) { throw $LIMIT; } $push(out, [key, val]); }); } catch (e) { if (e === $LIMIT) { return null; } throw e; } return out; }; \
$helpers.mapHas = function(m, k) { return $call($MapHas, m, k); }; \
$helpers.mapGet = function(m, k) { return $call($MapGet, m, k); }; \
$freeze($helpers); \
async function prepare(v) { \
const resolved = new $Map(); \
let cur = v; \
for (let round = 0; round < 16; round++) { \
const batch = []; \
const out = $prepareTurn(cur, $helpers, resolved, batch); \
if (batch.length === 0) { return out; } \
for (let i = 0; i < batch.length; i++) { \
const p = batch[i]; \
const val = await $call($then, p, (x) => x); \
$call($MapSet, resolved, p, val); \
} \
cur = out; \
} \
throw new $Error(\"too many nested promises\"); \
} \
return function(factory) { \
let pending = null; \
let outcome = null; \
function pause(status, arg1, arg2) { \
if (pending !== null || outcome !== null) { return $reject(new $Error(\"concurrent leary operations are not supported\")); } \
return new $Promise((resolve, reject) => { const p = $create(null); p.status = status; p.arg1 = arg1; p.arg2 = arg2; p.resolve = resolve; p.reject = reject; pending = p; }); \
} \
const ctx = $create(null); \
ctx.call = function(name, args) { return pause(\"call\", name, args); }; \
ctx.elicit = function(message, requestedSchema) { return pause(\"elicit\", message, requestedSchema); }; \
ctx.waitEvent = function(eventName, filter) { return pause(\"wait_event\", eventName, filter); }; \
ctx.emitEvent = function(eventName, payload) { return pause(\"emit_event\", eventName, payload); }; \
$freeze(ctx); \
async function emitState() { \
if (outcome !== null) { const a1 = await prepare(outcome.arg1); $emitTurn(outcome.status, a1, null); return null; } \
if (pending !== null) { const a1 = await prepare(pending.arg1); const a2 = await prepare(pending.arg2); $emitTurn(pending.status, a1, a2); return null; } \
$emitTurn(\"error\", \"workflow stalled without settling\", null); \
return null; \
} \
async function drain() { \
while (pending === null && outcome === null) { await $resolve(); } \
return emitState(); \
} \
const exports = $create(null); \
exports.start = async function(input) { \
$call($then, $call($then, $resolve(), () => factory()(input, ctx)), \
(value) => { const d = $create(null); d.status = \"done\"; d.arg1 = value; outcome = d; }, \
(err) => { const d = $create(null); d.status = \"error\"; d.arg1 = errVal(err); outcome = d; }, \
); \
return drain(); \
}; \
exports.resume = async function(ok) { \
const val = $takeIn(); \
const cur = pending; \
if (cur === null) { $emitTurn(\"error\", \"workflow is not paused\", null); return null; } \
pending = null; \
if (ok) { cur.resolve(val); } else { cur.reject(new $Error($String(val))); } \
return drain(); \
}; \
return $freeze(exports); \
}; \
})(); ";
