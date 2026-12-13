## Copyright (C) 2026 Paymos Labs <alex@paymos.io>
##
## This file is part of the Paymos GNU Octave package.
##
## This program is free software: you can redistribute it and/or modify
## it under the terms of the GNU General Public License as published by
## the Free Software Foundation, either version 3 of the License, or
## (at your option) any later version.
##
## This program is distributed in the hope that it will be useful,
## but WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
## GNU General Public License for more details.
##
## You should have received a copy of the GNU General Public License
## along with this program.  If not, see <https://www.gnu.org/licenses/>.

## -*- texinfo -*-
## @deftypefn  {} {@var{valid} =} paymos_verify_webhook (@var{raw_body}, @var{signature_header}, @var{secret})
## @deftypefnx {} {@var{valid} =} paymos_verify_webhook (@var{raw_body}, @var{signature_header}, @var{secret}, @var{tolerance_seconds})
## @deftypefnx {} {@var{valid} =} paymos_verify_webhook (@var{raw_body}, @var{signature_header}, @var{secret}, @var{tolerance_seconds}, @var{now_ts})
## @deftypefnx {} {[@var{valid}, @var{details}] =} paymos_verify_webhook (@dots{})
## Offline verification of a Paymos @code{X-Webhook-Signature} header.
##
## Verifies the HMAC-SHA256 signature over @code{@{t@}.@{raw_body@}} against
## all @code{v1=} candidates in @var{signature_header} (supporting secret
## rotation) using constant-time byte comparison and replay window enforcement
## (@code{abs (now_ts - t) <= tolerance_seconds}, default 300 seconds).
##
## Fails closed by returning @code{false} on any malformed, empty, duplicate,
## uppercase-hex, oversized (> 1 MiB body or > 4 KiB header), expired, or
## mismatched input.  When a second output @var{details} is requested, it is a
## struct with fields @code{valid}, @code{reason}, and @code{timestamp}.
##
## @seealso{paymos_sign_request, paymos_client}
## @end deftypefn

function [valid, details] = paymos_verify_webhook (raw_body, signature_header, ...
                                                   secret, tolerance_seconds = 300, ...
                                                   now_ts = [])

  if (nargin < 3 || nargin > 5)
    print_usage ();
  endif

  valid = false;
  details = struct ("valid", false, "reason", "invalid_input", "timestamp", NaN);

  max_ts = 253402300799;
  max_body_bytes = 1048576;
  max_header_bytes = 4096;
  max_header_segments = 32;
  max_v1_signatures = 16;

  ## 1. Validate webhook secret (non-empty single-row, no control chars or outer space)
  if (~ ischar (secret) || isempty (secret) || ~ isrow (secret))
    details.reason = "invalid_secret";
    return;
  endif
  sec_bytes = double (uint8 (secret));
  if (any (sec_bytes < 32 | sec_bytes == 127) || ...
      sec_bytes(1) == 32 || sec_bytes(end) == 32)
    details.reason = "invalid_secret";
    return;
  endif

  ## 2. Validate tolerance_seconds (non-logical finite integer in 0..max_ts)
  if (~ isnumeric (tolerance_seconds) || islogical (tolerance_seconds) || ...
      ~ isscalar (tolerance_seconds) || ~ isreal (tolerance_seconds) || ...
      ~ isfinite (tolerance_seconds))
    details.reason = "invalid_tolerance";
    return;
  endif
  tol_val = double (tolerance_seconds);
  if (floor (tol_val) ~= tol_val || tol_val < 0 || tol_val > max_ts)
    details.reason = "invalid_tolerance";
    return;
  endif

  ## 3. Validate now_ts (default current UTC Unix seconds)
  if (isempty (now_ts) && isnumeric (now_ts) && ~ islogical (now_ts))
    now_val = floor (time ());
  elseif (isnumeric (now_ts) && ~ islogical (now_ts) && ...
          isscalar (now_ts) && isreal (now_ts) && isfinite (now_ts))
    now_val = double (now_ts);
    if (floor (now_val) ~= now_val || now_val < 0 || now_val > max_ts)
      details.reason = "invalid_now";
      return;
    endif
  else
    details.reason = "invalid_now";
    return;
  endif

  ## 4. Validate raw_body bytes (<= 1 MiB)
  if (ischar (raw_body))
    if (~ isempty (raw_body) && ~ isrow (raw_body))
      details.reason = "invalid_payload";
      return;
    endif
    if (isempty (raw_body))
      body_bytes = zeros (1, 0, "uint8");
    else
      body_bytes = reshape (uint8 (raw_body), 1, []);
    endif
  elseif (isa (raw_body, "uint8"))
    if (isempty (raw_body))
      body_bytes = zeros (1, 0, "uint8");
    elseif (~ isvector (raw_body))
      details.reason = "invalid_payload";
      return;
    else
      body_bytes = reshape (raw_body, 1, []);
    endif
  else
    details.reason = "invalid_payload";
    return;
  endif

  if (numel (body_bytes) > max_body_bytes)
    details.reason = "payload_too_large";
    return;
  endif

  ## 5. Validate signature_header (visible ASCII 0x21..0x7E, <= 4096 bytes)
  if (~ ischar (signature_header) || isempty (signature_header) || ...
      ~ isrow (signature_header))
    details.reason = "malformed_header";
    return;
  endif
  hdr_bytes = double (uint8 (signature_header));
  hdr_len = numel (hdr_bytes);
  if (hdr_len == 0 || hdr_len > max_header_bytes || ...
      any (hdr_bytes < 33 | hdr_bytes > 126))
    details.reason = "malformed_header";
    return;
  endif

  ## Split strictly on ',' without collapsing empty segments
  comma_pos = find (hdr_bytes == 44);
  seg_starts = [1, comma_pos + 1];
  seg_ends = [comma_pos - 1, hdr_len];
  n_segs = numel (seg_starts);
  if (n_segs > max_header_segments)
    details.reason = "malformed_header";
    return;
  endif

  has_ts = false;
  ts_str = "";
  ts_val = NaN;
  v1_sigs = {};

  for i = 1:n_segs
    s_idx = seg_starts(i);
    e_idx = seg_ends(i);
    if (s_idx > e_idx)
      details.reason = "malformed_header";
      return;
    endif
    seg = signature_header(s_idx:e_idx);
    seg_b = hdr_bytes(s_idx:e_idx);
    eq_pos = find (seg_b == 61, 1);
    if (isempty (eq_pos) || eq_pos == 1 || eq_pos == numel (seg))
      details.reason = "malformed_header";
      return;
    endif

    key = seg(1:(eq_pos - 1));
    val = seg((eq_pos + 1):end);

    if (strcmp (key, "t"))
      if (has_ts)
        details.reason = "malformed_header";
        return;
      endif
      vb = double (uint8 (val));
      if (numel (vb) < 1 || numel (vb) > 12 || ...
          vb(1) < 49 || vb(1) > 57 || ~ all (vb >= 48 & vb <= 57))
        details.reason = "malformed_header";
        return;
      endif
      parsed_ts = str2double (val);
      if (~ isfinite (parsed_ts) || parsed_ts < 1 || parsed_ts > max_ts)
        details.reason = "malformed_header";
        return;
      endif
      has_ts = true;
      ts_str = val;
      ts_val = parsed_ts;
    elseif (strcmp (key, "v1"))
      if (numel (v1_sigs) >= max_v1_signatures)
        details.reason = "malformed_header";
        return;
      endif
      [hex_ok, decoded] = decode_lower_hex64 (val);
      if (~ hex_ok)
        details.reason = "malformed_header";
        return;
      endif
      v1_sigs{end + 1} = decoded;
    else
      details.reason = "malformed_header";
      return;
    endif
  endfor

  if (~ has_ts || isempty (v1_sigs))
    details.reason = "malformed_header";
    return;
  endif

  details.timestamp = ts_val;

  ## 6. Replay tolerance check
  if (abs (now_val - ts_val) > tol_val)
    details.reason = "timestamp_outside_tolerance";
    return;
  endif

  ## 7. Compute HMAC-SHA256(secret, "{t}.{raw_body}") and compare all v1 in constant time
  prefix_bytes = uint8 ([ts_str, "."]);
  expected = paymos_hmac_sha256 (secret, [prefix_bytes, body_bytes]);

  matched = false;
  for i = 1:numel (v1_sigs)
    matched = matched | paymos_ct_equal (expected, v1_sigs{i});
  endfor

  if (matched)
    valid = true;
    details.valid = true;
    details.reason = "ok";
  else
    details.reason = "signature_mismatch";
  endif

endfunction

function [ok, out] = decode_lower_hex64 (s)
  ok = false;
  out = zeros (1, 32, "uint8");
  vb = double (uint8 (s));
  if (numel (vb) ~= 64)
    return;
  endif
  for k = 1:32
    hi = lower_hex_nibble (vb(2 * k - 1));
    lo = lower_hex_nibble (vb(2 * k));
    if (hi < 0 || lo < 0)
      return;
    endif
    out(k) = uint8 (hi * 16 + lo);
  endfor
  ok = true;
endfunction

function n = lower_hex_nibble (c)
  if (c >= 48 && c <= 57)
    n = c - 48;
  elseif (c >= 97 && c <= 102)
    n = c - 87;
  else
    n = -1;
  endif
endfunction


## Conformance vector 4/20: dual-v1 webhook rotation (contract.json)
%!test
%! secret = "whsec_test_secret";
%! raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
%! header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
%! [ok, info] = paymos_verify_webhook (raw_body, header, secret, 300, 1700000000);
%! assert (ok);
%! assert (info.valid);
%! assert (info.reason, "ok");
%! assert (info.timestamp, 1700000000);
%! ## Exact boundary tolerances and uint8 raw body
%! assert (paymos_verify_webhook (uint8 (raw_body), header, secret, 300, 1700000300));
%! assert (paymos_verify_webhook (raw_body, header, secret, 300, 1699999700));
%! [ok_late, info_late] = paymos_verify_webhook (raw_body, header, secret, 300, 1700000301);
%! assert (~ ok_late);
%! assert (info_late.reason, "timestamp_outside_tolerance");
%! assert (~ paymos_verify_webhook (raw_body, header, secret, 300, 1699999699));
%! assert (~ paymos_verify_webhook ([raw_body, " "], header, secret, 300, 1700000000));

## Conformance vectors 5..12/20: TON raw & friendly v1 webhooks (contract.json)
%!test
%! secret = "whsec_sdk_fixture";
%! vectors = { ...
%!   "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c", ...
%!   '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}'; ...
%!   "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26", ...
%!   '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'; ...
%!   "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649", ...
%!   '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}'; ...
%!   "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b", ...
%!   '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'; ...
%!   "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3", ...
%!   '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}'; ...
%!   "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e", ...
%!   '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'; ...
%!   "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b", ...
%!   '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}'; ...
%!   "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3", ...
%!   '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}' ...
%! };
%! for i = 1:rows (vectors)
%!   assert (paymos_verify_webhook (vectors{i, 2}, vectors{i, 1}, secret, 300, 1700000000));
%! endfor

## Conformance vectors 13..20/20: TON v1 & v2 webhooks (contract.json)
%!test
%! secret = "whsec_sdk_fixture";
%! vectors = { ...
%!   "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196", ...
%!   '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}'; ...
%!   "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63", ...
%!   '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'; ...
%!   "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba", ...
%!   '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'; ...
%!   "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557", ...
%!   '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}'; ...
%!   "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea", ...
%!   '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}'; ...
%!   "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5", ...
%!   '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'; ...
%!   "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276", ...
%!   '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'; ...
%!   "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f", ...
%!   '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}' ...
%! };
%! for i = 1:rows (vectors)
%!   assert (paymos_verify_webhook (vectors{i, 2}, vectors{i, 1}, secret, 300, 1700000000));
%! endfor

## Fail-closed tests: malformed headers, uppercase hex, duplicate t=, invalid configs
%!test
%! secret = "whsec_test_secret";
%! raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
%! sig_hex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
%! good_hdr = ["t=1700000000,v1=", sig_hex];
%! bad_headers = { ...
%!   "", ...
%!   "   ", ...
%!   [" ", good_hdr], ...
%!   [good_hdr, " "], ...
%!   ["t=1700000000, v1=", sig_hex], ...
%!   ["t=1700000000,v1=", toupper(sig_hex)], ...
%!   ["t=1700000000,t=1700000000,v1=", sig_hex], ...
%!   ["t=0,v1=", sig_hex], ...
%!   ["t=01700000000,v1=", sig_hex], ...
%!   ["t=+1700000000,v1=", sig_hex], ...
%!   ["t=-1700000000,v1=", sig_hex], ...
%!   "t=1700000000", ...
%!   ["v1=", sig_hex], ...
%!   [good_hdr, ","], ...
%!   ["t=1700000000,,v1=", sig_hex], ...
%!   [good_hdr, char(10)], ...
%!   "t=1700000000,v1=deadbeef", ...
%!   [good_hdr, ",foo=bar"], ...
%!   [good_hdr, ",v2=", sig_hex], ...
%!   ["T=1700000000,v1=", sig_hex], ...
%!   ["t=1700000000,V1=", sig_hex] ...
%! };
%! for i = 1:numel (bad_headers)
%!   [ok, info] = paymos_verify_webhook (raw_body, bad_headers{i}, secret, 300, 1700000000);
%!   assert (~ ok);
%!   assert (info.reason, "malformed_header");
%! endfor
%! ## Invalid secrets, tolerances, and now timestamps fail closed
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, "", 300, 1700000000));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, " whsec_test_secret", 300, 1700000000));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, ["whsec", char(10)], 300, 1700000000));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, secret, -1, 1700000000));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, secret, 300.5, 1700000000));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, secret, true, 1700000000));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, secret, NaN, 1700000000));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, secret, 300, -1));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, secret, 300, 1700000000.5));
%! assert (~ paymos_verify_webhook (raw_body, good_hdr, secret, 300, true));
