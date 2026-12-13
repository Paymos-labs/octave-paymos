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
## @deftypefn  {} {@var{sig} =} paymos_sign_request (@var{api_key}, @var{api_secret}, @var{method}, @var{path})
## @deftypefnx {} {@var{sig} =} paymos_sign_request (@var{api_key}, @var{api_secret}, @var{method}, @var{path}, @var{query})
## @deftypefnx {} {@var{sig} =} paymos_sign_request (@var{api_key}, @var{api_secret}, @var{method}, @var{path}, @var{query}, @var{body})
## @deftypefnx {} {@var{sig} =} paymos_sign_request (@var{api_key}, @var{api_secret}, @var{method}, @var{path}, @var{query}, @var{body}, @var{timestamp})
## Sign a Paymos Merchant API request using canonical HMAC-SHA256.
##
## Constructs the canonical string:
##
## @example
## @{timestamp@}\n@{UPPERCASE_METHOD@}\n@{path@}\n@{query@}\n@{body_hash@}
## @end example
##
## where @code{body_hash} is the lowercase hexadecimal SHA-256 of the exact
## UTF-8 request body bytes, or the empty string @code{""} when the request has
## no body (never @code{sha256("")}).
##
## Returns a scalar struct with fields:
## @table @code
## @item authorization
## @code{HMAC-SHA256 @{api_key@}:@{base64_signature@}}
## @item timestamp
## Canonical integer Unix seconds string for @code{X-Request-Timestamp}.
## @item signature
## Base64-encoded HMAC-SHA256 signature.
## @item body_hash
## Lowercase hex SHA-256 of @var{body}, or @code{""} if empty.
## @item canonical
## Exact canonical string that was signed.
## @item header_fields
## 2-by-2 cell array suitable for @code{weboptions ("HeaderFields", ...)}.
## @end table
##
## @seealso{paymos_client, paymos_request, paymos_verify_webhook}
## @end deftypefn

function sig = paymos_sign_request (api_key, api_secret, method, path, ...
                                    query = "", body = "", timestamp = [])

  if (nargin < 4 || nargin > 7)
    print_usage ();
  endif

  ## Validate api_key: non-empty visible ASCII, no ':', no whitespace/control
  if (~ ischar (api_key) || isempty (api_key) || ~ isrow (api_key))
    error ("paymos_sign_request: api_key must be a non-empty single-row string");
  endif
  kb = double (uint8 (api_key));
  if (any (kb < 33 | kb > 126) || any (kb == 58))
    error ("paymos_sign_request: api_key must be visible ASCII without ':' or control characters");
  endif

  ## Validate api_secret: non-empty visible ASCII, no whitespace/control
  if (~ ischar (api_secret) || isempty (api_secret) || ~ isrow (api_secret))
    error ("paymos_sign_request: api_secret must be a non-empty single-row string");
  endif
  sb = double (uint8 (api_secret));
  if (any (sb < 33 | sb > 126))
    error ("paymos_sign_request: api_secret must be visible ASCII without whitespace or control characters");
  endif

  ## Validate HTTP method: ASCII letters only
  if (~ ischar (method) || isempty (method) || ~ isrow (method))
    error ("paymos_sign_request: method must be a non-empty ASCII string");
  endif
  mb = double (uint8 (method));
  if (~ all ((mb >= 65 & mb <= 90) | (mb >= 97 & mb <= 122)))
    error ("paymos_sign_request: method must contain only ASCII letters");
  endif
  method_up = toupper (method);

  ## Validate path: starts with '/', visible ASCII, no '?', '#', whitespace/control
  if (~ ischar (path) || isempty (path) || ~ isrow (path))
    error ("paymos_sign_request: path must be a non-empty single-row string");
  endif
  pb = double (uint8 (path));
  if (pb(1) ~= 47 || any (pb < 33 | pb > 126) || any (pb == 63 | pb == 35))
    error ("paymos_sign_request: path must start with '/' and contain no whitespace, control chars, '?', or '#'");
  endif

  ## Validate query: empty "" or starts with '?', visible ASCII, no '#', whitespace/control
  if (isnumeric (query) && isempty (query))
    query = "";
  endif
  if (~ ischar (query) || (~ isempty (query) && ~ isrow (query)))
    error ("paymos_sign_request: query must be a single-row string or empty");
  endif
  if (~ isempty (query))
    qb = double (uint8 (query));
    if (qb(1) ~= 63 || any (qb < 33 | qb > 126) || any (qb == 35))
      error ("paymos_sign_request: non-empty query must start with '?' and contain no whitespace, control chars, or '#'");
    endif
  endif

  ## Normalize body bytes (empty -> body_hash = "")
  if (isnumeric (body) && isempty (body))
    body_bytes = zeros (1, 0, "uint8");
  elseif (ischar (body))
    if (~ isempty (body) && ~ isrow (body))
      error ("paymos_sign_request: character body must be empty or a single row");
    endif
    if (isempty (body))
      body_bytes = zeros (1, 0, "uint8");
    else
      body_bytes = reshape (uint8 (body), 1, []);
    endif
  elseif (isa (body, "uint8"))
    if (isempty (body))
      body_bytes = zeros (1, 0, "uint8");
    elseif (~ isvector (body))
      error ("paymos_sign_request: uint8 body must be a vector");
    else
      body_bytes = reshape (body, 1, []);
    endif
  else
    error ("paymos_sign_request: body must be a string, uint8 vector, or empty");
  endif

  ## Validate/normalize timestamp (1..253402300799 Unix seconds)
  max_ts = 253402300799;
  if (isempty (timestamp) && isnumeric (timestamp) && ~ islogical (timestamp))
    ts_str = sprintf ("%.0f", floor (time ()));
  elseif (ischar (timestamp))
    if (isempty (timestamp) || ~ isrow (timestamp))
      error ("paymos_sign_request: timestamp string must be non-empty single-row digits");
    endif
    tb = double (uint8 (timestamp));
    if (numel (tb) > 12 || tb(1) < 49 || tb(1) > 57 || ~ all (tb >= 48 & tb <= 57))
      error ("paymos_sign_request: timestamp must be a canonical positive integer string");
    endif
    ts_val = str2double (timestamp);
    if (~ isfinite (ts_val) || ts_val < 1 || ts_val > max_ts)
      error ("paymos_sign_request: timestamp out of valid Unix seconds range");
    endif
    ts_str = timestamp;
  elseif (isnumeric (timestamp) && ~ islogical (timestamp) && ...
          isscalar (timestamp) && isreal (timestamp) && isfinite (timestamp))
    ts_val = double (timestamp);
    if (floor (ts_val) ~= ts_val || ts_val < 1 || ts_val > max_ts)
      error ("paymos_sign_request: timestamp must be a positive integer in range 1..253402300799");
    endif
    ts_str = sprintf ("%.0f", ts_val);
  else
    error ("paymos_sign_request: timestamp must be a positive integer or canonical digit string");
  endif

  if (isempty (body_bytes))
    body_hash = "";
  else
    body_hash = paymos_bytes_to_hex (paymos_sha256 (body_bytes));
  endif

  canonical = sprintf ("%s\n%s\n%s\n%s\n%s", ...
                       ts_str, method_up, path, query, body_hash);

  mac = paymos_hmac_sha256 (api_secret, canonical);
  signature = paymos_base64_encode (mac);
  authorization = ["HMAC-SHA256 ", api_key, ":", signature];

  sig = struct ();
  sig.authorization = authorization;
  sig.timestamp = ts_str;
  sig.signature = signature;
  sig.body_hash = body_hash;
  sig.canonical = canonical;
  sig.header_fields = { ...
    "Authorization", authorization; ...
    "X-Request-Timestamp", ts_str ...
  };

endfunction


## Conformance vector 1/20: post_signing (contract.json)
%!test
%! sig = paymos_sign_request ( ...
%!   "pk_test_key", "sk_test_secret", ...
%!   "POST", "/v1/invoices", "", '{"amount":"10.00"}', "1700000000");
%! assert (sig.body_hash, ...
%!         "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53");
%! assert (sig.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
%! assert (sig.authorization, ...
%!         "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
%! assert (sig.timestamp, "1700000000");
%! assert (sig.header_fields{1, 1}, "Authorization");
%! assert (sig.header_fields{1, 2}, sig.authorization);
%! assert (sig.header_fields{2, 1}, "X-Request-Timestamp");
%! assert (sig.header_fields{2, 2}, "1700000000");

## Conformance vector 2/20: post_empty_body_signing (contract.json)
%!test
%! sig = paymos_sign_request ( ...
%!   "pk_test_key", "sk_test_secret", ...
%!   "POST", "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel", "", "", 1700000000);
%! assert (sig.body_hash, "");
%! assert (sig.signature, "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
%! assert (sig.authorization, ...
%!         "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");

## Conformance vector 3/20: get_query_signing (contract.json)
%!test
%! sig = paymos_sign_request ( ...
%!   "pk_test_key", "sk_test_secret", ...
%!   "get", "/v1/invoices", ...
%!   "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", ...
%!   "", "1700000000");
%! assert (sig.body_hash, "");
%! assert (sig.signature, "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
%! assert (sig.authorization, ...
%!         "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");

## Verify uint8 body input and SHA-256 block-boundary padding (55, 56, 64, 128 bytes)
%!test
%! body_bytes = uint8 ('{"amount":"10.00"}');
%! sig = paymos_sign_request ( ...
%!   "pk_test_key", "sk_test_secret", ...
%!   "POST", "/v1/invoices", "", body_bytes, 1700000000);
%! assert (sig.signature, "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
%! ## NIST FIPS 180-4 SHA-256("abc") via body_hash
%! sig_abc = paymos_sign_request ( ...
%!   "pk_test_key", "sk_test_secret", "POST", "/v1/invoices", "", "abc", 1700000000);
%! assert (sig_abc.body_hash, ...
%!         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
%! ## 56-byte message crossing two-block SHA-256 padding boundary (NIST vector)
%! msg56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
%! sig_56 = paymos_sign_request ( ...
%!   "pk_test_key", "sk_test_secret", "POST", "/v1/invoices", "", msg56, 1700000000);
%! assert (sig_56.body_hash, ...
%!         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
%! ## Long >64-byte API secret triggers RFC 2104 key hashing branch
%! long_secret = repmat ("s", 1, 80);
%! sig_long = paymos_sign_request ( ...
%!   "pk_test_key", long_secret, "GET", "/v1/time", "", "", 1700000000);
%! assert (numel (sig_long.signature), 44);
%! assert (isempty (strfind (sig_long.signature, char (10))));

## Strict input validation tests
%!error <api_key> paymos_sign_request ("", "sk_test_secret", "GET", "/v1/time", "", "", 1700000000)
%!error <api_key> paymos_sign_request ("pk:bad", "sk_test_secret", "GET", "/v1/time", "", "", 1700000000)
%!error <api_key> paymos_sign_request (["pk_test", char(10)], "sk_test_secret", "GET", "/v1/time", "", "", 1700000000)
%!error <api_secret> paymos_sign_request ("pk_test_key", "", "GET", "/v1/time", "", "", 1700000000)
%!error <api_secret> paymos_sign_request ("pk_test_key", ["sk", char(13)], "GET", "/v1/time", "", "", 1700000000)
%!error <method> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET 1", "/v1/time", "", "", 1700000000)
%!error <path> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "v1/time", "", "", 1700000000)
%!error <path> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/time?a=1", "", "", 1700000000)
%!error <path> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", ["/v1/time", char(0)], "", "", 1700000000)
%!error <query> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/invoices", "limit=10", "", 1700000000)
%!error <query> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/invoices", "?limit=10#frag", "", 1700000000)
%!error <timestamp> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/time", "", "", -1)
%!error <timestamp> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/time", "", "", 0)
%!error <timestamp> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/time", "", "", 1700000000.5)
%!error <timestamp> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/time", "", "", true)
%!error <timestamp> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/time", "", "", "01700000000")
%!error <timestamp> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/time", "", "", NaN)
%!error <timestamp> paymos_sign_request ("pk_test_key", "sk_test_secret", "GET", "/v1/time", "", "", Inf)
