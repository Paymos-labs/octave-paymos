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
## @deftypefn {} {@var{query} =} paymos_build_query (@var{params})
## Build a canonical RFC 3986 query string (with leading @code{?} when
## non-empty, or @code{""} when empty) from a scalar struct @var{params}.
##
## Keys and repeated parameter values (supplied as cell arrays) are sorted
## lexicographically to match the Paymos Merchant API request signing contract.
## @end deftypefn

function query = paymos_build_query (params)

  if (nargin ~= 1)
    error ("paymos_build_query: expected exactly 1 input argument");
  endif

  if (isempty (params))
    query = "";
    return;
  endif

  if (~ isstruct (params) || ~ isscalar (params))
    error ("paymos_build_query: params must be a scalar struct or empty");
  endif

  keys = fieldnames (params);
  if (isempty (keys))
    query = "";
    return;
  endif

  pair_keys = {};
  pair_vals = {};

  for i = 1:numel (keys)
    k = keys{i};
    v = params.(k);

    if (isnumeric (v) && isempty (v))
      continue;
    endif

    if (has_ctrl_chars (k))
      error ("paymos_build_query: parameter key contains control characters");
    endif

    if (iscell (v))
      if (isempty (v))
        error ("paymos_build_query: parameter '%s' list cannot be empty", k);
      endif
      for j = 1:numel (v)
        sv = scalar_to_str (k, v{j});
        pair_keys{end + 1} = k;
        pair_vals{end + 1} = sv;
      endfor
    else
      sv = scalar_to_str (k, v);
      pair_keys{end + 1} = k;
      pair_vals{end + 1} = sv;
    endif
  endfor

  n = numel (pair_keys);
  if (n == 0)
    query = "";
    return;
  endif

  ## Insertion sort by (key, value) lexicographically (exact byte order)
  order = 1:n;
  for i = 2:n
    cur = order(i);
    j = i - 1;
    while (j >= 1 && pair_greater (pair_keys{order(j)}, pair_vals{order(j)}, ...
                                   pair_keys{cur}, pair_vals{cur}))
      order(j + 1) = order(j);
      j = j - 1;
    endwhile
    order(j + 1) = cur;
  endfor

  encoded = cell (1, n);
  for i = 1:n
    idx = order(i);
    encoded{i} = [rfc3986_encode(pair_keys{idx}), "=", rfc3986_encode(pair_vals{idx})];
  endfor

  query = ["?", strjoin(encoded, "&")];

endfunction

function tf = has_ctrl_chars (s)
  b = uint8 (s);
  tf = any (b < 32 | b == 127);
endfunction

function s = scalar_to_str (k, v)
  if (ischar (v))
    if (isempty (v) || ~ isrow (v))
      error ("paymos_build_query: parameter '%s' must be a non-empty single-row string", k);
    endif
    if (has_ctrl_chars (v))
      error ("paymos_build_query: parameter '%s' contains control characters", k);
    endif
    s = v;
  elseif (islogical (v) && isscalar (v))
    if (v)
      s = "true";
    else
      s = "false";
    endif
  elseif (isnumeric (v) && isscalar (v) && isreal (v) && isfinite (v) && floor (v) == v)
    num_val = double (v);
    if (num_val == 0)
      num_val = 0;
    endif
    s = sprintf ("%.0f", num_val);
  else
    error ("paymos_build_query: unsupported value type for parameter '%s'", k);
  endif
endfunction

function tf = pair_greater (k1, v1, k2, v2)
  c = cmp_bytes (k1, k2);
  if (c ~= 0)
    tf = (c > 0);
  else
    tf = (cmp_bytes (v1, v2) > 0);
  endif
endfunction

function c = cmp_bytes (a, b)
  ba = uint8 (a);
  bb = uint8 (b);
  m = min (numel (ba), numel (bb));
  for i = 1:m
    if (ba(i) ~= bb(i))
      c = double (ba(i)) - double (bb(i));
      return;
    endif
  endfor
  c = numel (ba) - numel (bb);
endfunction

function out = rfc3986_encode (s)
  persistent hex_digits;
  if (isempty (hex_digits))
    hex_digits = "0123456789ABCDEF";
  endif
  b = uint8 (s);
  if (isempty (b))
    out = "";
    return;
  endif
  parts = cell (1, numel (b));
  for i = 1:numel (b)
    c = double (b(i));
    is_unreserved = ...
      (c >= 65 && c <= 90) || ...
      (c >= 97 && c <= 122) || ...
      (c >= 48 && c <= 57) || ...
      c == 45 || c == 46 || c == 95 || c == 126;
    if (is_unreserved)
      parts{i} = char (c);
    else
      hi = floor (c / 16) + 1;
      lo = mod (c, 16) + 1;
      parts{i} = ["%", hex_digits(hi), hex_digits(lo)];
    endif
  endfor
  out = [parts{:}];
endfunction
