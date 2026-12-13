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
## @deftypefn  {} {@var{balances} =} paymos_get_balances (@var{client})
## @deftypefnx {} {@var{balances} =} paymos_get_balances (@var{client}, @var{timestamp})
## Retrieve unified merchant balances per asset via @code{GET /v1/balances}.
##
## Requires a Payout API key (@code{rk_live_*} or @code{rk_test_*}).  Paymos
## holds unified double-entry merchant balances per asset across deposit
## networks (separating available and on-hold balances).
##
## @seealso{paymos_client, paymos_request, paymos_assets}
## @end deftypefn

function balances = paymos_get_balances (client, timestamp = [])

  if (nargin < 1 || nargin > 2)
    print_usage ();
  endif

  balances = paymos_request (client, "GET", "/v1/balances", "", "", timestamp);

endfunction


%!test
%! mock_tr = @(m, u, h, b, o) jsonencode (struct ( ...
%!   "method", m, "url", u, "body", b, "auth", h{1, 2}));
%! client = paymos_client ("rk_test_key", "rs_test_secret", "transport", mock_tr);
%! res = paymos_get_balances (client, 1700000000);
%! assert (res.method, "GET");
%! assert (res.url, "https://api.paymos.io/v1/balances");
%! assert (res.body, "");
%! assert (~ isempty (strfind (res.auth, "HMAC-SHA256 rk_test_key:")));
