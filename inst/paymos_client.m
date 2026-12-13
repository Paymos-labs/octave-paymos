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
## @deftypefn  {} {@var{client} =} paymos_client (@var{api_key}, @var{api_secret})
## @deftypefnx {} {@var{client} =} paymos_client (@var{api_key}, @var{api_secret}, @var{base_url})
## @deftypefnx {} {@var{client} =} paymos_client (@var{api_key}, @var{api_secret}, @var{base_url}, @var{timeout})
## @deftypefnx {} {@var{client} =} paymos_client (@var{api_key}, @var{api_secret}, @var{name}, @var{value}, @dots{})
## Create a validated Paymos Merchant API client configuration struct.
##
## Paymos uses a single shared host @code{https://api.paymos.io} for both
## Production and Sandbox; environment selection is determined by the API key
## prefix (@code{pk_live_*} / @code{rk_live_*} vs
## @code{pk_test_*} / @code{rk_test_*}).
##
## Optional name-value arguments:
## @table @code
## @item base_url
## HTTPS base URL (default @code{"https://api.paymos.io"}).  Trailing slashes
## are normalized; non-@code{https://} schemes, embedded credentials (@code{@@}),
## query strings, fragments, backslashes, and control characters are rejected.
## @item timeout
## Request timeout in seconds, strictly in @code{(0, 300]} (default @code{30}).
## @item certificate_filename
## TLS CA bundle path or @code{"default"} (default @code{"default"}).  Empty
## values are rejected so TLS verification is never disabled.
## @item transport
## Optional function handle @code{@@(method, url, headers, body, opts)} used
## to override HTTP transport in tests.
## @end table
##
## @seealso{paymos_request, paymos_sign_request}
## @end deftypefn

function client = paymos_client (api_key, api_secret, varargin)

  if (nargin < 2)
    print_usage ();
  endif

  base_url = "https://api.paymos.io";
  timeout = 30;
  certificate_filename = "default";
  transport = [];

  n_opt = numel (varargin);
  known_opts = {"base_url", "timeout", "certificate_filename", "transport"};

  if (n_opt > 0)
    if (ischar (varargin{1}) && isrow (varargin{1}) && ...
        any (strcmp (varargin{1}, known_opts)))
      if (mod (n_opt, 2) ~= 0)
        error ("paymos_client: name-value options must occur in pairs");
      endif
      for i = 1:2:n_opt
        opt_name = varargin{i};
        opt_val = varargin{i + 1};
        if (~ ischar (opt_name) || ~ isrow (opt_name))
          error ("paymos_client: option names must be strings");
        endif
        if (strcmp (opt_name, "base_url"))
          base_url = opt_val;
        elseif (strcmp (opt_name, "timeout"))
          timeout = opt_val;
        elseif (strcmp (opt_name, "certificate_filename"))
          certificate_filename = opt_val;
        elseif (strcmp (opt_name, "transport"))
          transport = opt_val;
        else
          error ("paymos_client: unknown option '%s'", opt_name);
        endif
      endfor
    elseif (n_opt == 1)
      base_url = varargin{1};
    elseif (n_opt == 2)
      base_url = varargin{1};
      timeout = varargin{2};
    else
      error ("paymos_client: invalid optional arguments");
    endif
  endif

  ## Validate api_key
  if (~ ischar (api_key) || isempty (api_key) || ~ isrow (api_key))
    error ("paymos_client: api_key must be a non-empty single-row string");
  endif
  kb = double (uint8 (api_key));
  if (any (kb < 33 | kb > 126) || any (kb == 58))
    error ("paymos_client: api_key must be visible ASCII without ':' or control characters");
  endif

  ## Validate api_secret
  if (~ ischar (api_secret) || isempty (api_secret) || ~ isrow (api_secret))
    error ("paymos_client: api_secret must be a non-empty single-row string");
  endif
  sb = double (uint8 (api_secret));
  if (any (sb < 33 | sb > 126))
    error ("paymos_client: api_secret must be visible ASCII without whitespace or control characters");
  endif

  ## Validate and normalize base_url
  norm_url = normalize_https_base_url (base_url);

  ## Validate timeout
  if (~ isnumeric (timeout) || islogical (timeout) || ~ isscalar (timeout) || ...
      ~ isreal (timeout) || ~ isfinite (timeout) || ...
      double (timeout) <= 0 || double (timeout) > 300)
    error ("paymos_client: timeout must be a finite real scalar in (0, 300]");
  endif

  ## Validate certificate_filename (never allow "" or whitespace-only which disables TLS)
  if (~ ischar (certificate_filename) || isempty (certificate_filename) || ...
      ~ isrow (certificate_filename) || isempty (strtrim (certificate_filename)))
    error ("paymos_client: certificate_filename must be 'default' or a non-empty CA bundle path");
  endif
  cb = double (uint8 (certificate_filename));
  if (any (cb < 32 | cb == 127))
    error ("paymos_client: certificate_filename must not contain control characters");
  endif

  ## Validate optional transport hook
  if (~ isempty (transport) && ~ isa (transport, "function_handle"))
    error ("paymos_client: transport must be a function handle or empty");
  endif

  client = struct ();
  client.api_key = api_key;
  client.api_secret = api_secret;
  client.base_url = norm_url;
  client.timeout = double (timeout);
  client.user_agent = "paymos-octave/1.0.0";
  client.certificate_filename = certificate_filename;
  client.transport = transport;

endfunction

function out = normalize_https_base_url (raw_url)
  if (~ ischar (raw_url) || isempty (raw_url) || ~ isrow (raw_url))
    error ("paymos_client: base_url must be a non-empty single-row string");
  endif

  b = double (uint8 (raw_url));
  if (any (b < 33 | b > 126))
    error ("paymos_client: base_url must not contain whitespace, control chars, or non-ASCII bytes");
  endif
  if (any (b == 92 | b == 63 | b == 35 | b == 64))
    error ("paymos_client: base_url must not contain userinfo ('@'), query ('?'), fragment ('#'), or '\\'");
  endif

  if (numel (raw_url) <= 8 || ~ strcmp (raw_url(1:8), "https://"))
    error ("paymos_client: base_url must use strict https:// scheme");
  endif

  ## Strip trailing slashes after https://
  end_idx = numel (raw_url);
  while (end_idx > 8 && raw_url(end_idx) == "/")
    end_idx = end_idx - 1;
  endwhile

  authority = raw_url(9:end_idx);
  if (isempty (authority) || ~ isempty (strfind (authority, "/")))
    error ("paymos_client: base_url must be a bare https://host[:port] origin without path segments");
  endif

  colon_pos = strfind (authority, ":");
  if (numel (colon_pos) > 1)
    error ("paymos_client: malformed host or port in base_url");
  elseif (numel (colon_pos) == 1)
    host = authority(1:(colon_pos - 1));
    port_str = authority((colon_pos + 1):end);
    pb = double (uint8 (port_str));
    if (isempty (pb) || numel (pb) > 5 || pb(1) < 49 || pb(1) > 57 || ...
        ~ all (pb >= 48 & pb <= 57))
      error ("paymos_client: invalid port in base_url");
    endif
    port_num = str2double (port_str);
    if (~ isfinite (port_num) || port_num < 1 || port_num > 65535)
      error ("paymos_client: port in base_url must be in 1..65535");
    endif
  else
    host = authority;
    port_str = "";
  endif

  host_lower = tolower (host);
  hb = double (uint8 (host_lower));
  if (isempty (hb) || numel (hb) > 253 || hb(1) == 46 || hb(end) == 46 || ...
      hb(1) == 45 || hb(end) == 45 || ...
      ~ isempty (strfind (host_lower, "..")) || ...
      ~ isempty (strfind (host_lower, ".-")) || ...
      ~ isempty (strfind (host_lower, "-.")))
    error ("paymos_client: malformed hostname in base_url");
  endif
  ok_host = (hb >= 97 & hb <= 122) | (hb >= 48 & hb <= 57) | (hb == 45) | (hb == 46);
  if (~ all (ok_host))
    error ("paymos_client: hostname contains invalid characters");
  endif

  if (isempty (port_str))
    out = ["https://", host_lower];
  else
    out = ["https://", host_lower, ":", port_str];
  endif
endfunction


%!test
%! c = paymos_client ("pk_test_123", "sk_test_456");
%! assert (c.api_key, "pk_test_123");
%! assert (c.api_secret, "sk_test_456");
%! assert (c.base_url, "https://api.paymos.io");
%! assert (c.timeout, 30);
%! assert (c.user_agent, "paymos-octave/1.0.0");
%! assert (c.certificate_filename, "default");
%! assert (isempty (c.transport));
%!
%! c2 = paymos_client ("pk_live_abc", "sk_live_xyz", "https://API.PAYMOS.IO///", 15);
%! assert (c2.base_url, "https://api.paymos.io");
%! assert (c2.timeout, 15);
%!
%! c3 = paymos_client ("rk_test_abc", "rs_test_xyz", ...
%!                     "base_url", "https://api.paymos.io/", "timeout", 45);
%! assert (c3.base_url, "https://api.paymos.io");
%! assert (c3.timeout, 45);

%!error <https://> paymos_client ("pk_test_1", "sk_test_1", "http://api.paymos.io")
%!error <userinfo> paymos_client ("pk_test_1", "sk_test_1", "https://user:pass@api.paymos.io")
%!error <query> paymos_client ("pk_test_1", "sk_test_1", "https://api.paymos.io?a=1")
%!error <fragment> paymos_client ("pk_test_1", "sk_test_1", "https://api.paymos.io#frag")
%!error <whitespace> paymos_client ("pk_test_1", "sk_test_1", ["https://api.paymos.io", char(10)])
%!error <origin> paymos_client ("pk_test_1", "sk_test_1", "https://api.paymos.io/v1")
%!error <api_key> paymos_client ("", "sk_test_1")
%!error <api_key> paymos_client ("pk:bad", "sk_test_1")
%!error <api_secret> paymos_client ("pk_test_1", "")
%!error <timeout> paymos_client ("pk_test_1", "sk_test_1", "timeout", 0)
%!error <timeout> paymos_client ("pk_test_1", "sk_test_1", "timeout", -5)
%!error <timeout> paymos_client ("pk_test_1", "sk_test_1", "timeout", NaN)
%!error <timeout> paymos_client ("pk_test_1", "sk_test_1", "timeout", true)
%!error <certificate_filename> paymos_client ("pk_test_1", "sk_test_1", "certificate_filename", "")
%!error <certificate_filename> paymos_client ("pk_test_1", "sk_test_1", "certificate_filename", "   ")
