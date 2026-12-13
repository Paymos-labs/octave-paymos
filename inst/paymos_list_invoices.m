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
## @deftypefn  {} {@var{result} =} paymos_list_invoices (@var{client})
## @deftypefnx {} {@var{result} =} paymos_list_invoices (@var{client}, @var{params})
## @deftypefnx {} {@var{result} =} paymos_list_invoices (@var{client}, @var{params}, @var{timestamp})
## List Paymos invoices via @code{GET /v1/invoices}.
##
## Optional @var{params} may be a scalar struct of query filters (for example
## @code{project_id}, @code{status} as a string or cell array of strings,
## @code{limit}, @code{cursor}, @code{external_order_id}, @code{created_from},
## @code{created_to}).  Keys and repeated values are RFC 3986 encoded and sorted
## lexicographically before signing.
##
## Requires a Payment API key (@code{pk_live_*} or @code{pk_test_*}).
##
## @seealso{paymos_create_invoice, paymos_get_invoice, paymos_cancel_invoice}
## @end deftypefn

function result = paymos_list_invoices (client, params = struct (), timestamp = [])

  if (nargin < 1 || nargin > 3)
    print_usage ();
  endif

  if (isempty (params))
    query = "";
  elseif (isstruct (params))
    query = params;
  else
    error ("paymos_list_invoices: params must be a scalar struct or empty");
  endif

  result = paymos_request (client, "GET", "/v1/invoices", query, "", timestamp);

endfunction


%!test
%! mock_tr = @(m, u, h, b, o) jsonencode (struct ( ...
%!   "method", m, "url", u, "auth", h{1, 2}));
%! client = paymos_client ("pk_test_key", "sk_test_secret", "transport", mock_tr);
%! params = struct ("project_id", "prj/a", "limit", 50);
%! params.status = {"paid_over", "paid"};
%! res = paymos_list_invoices (client, params, 1700000000);
%! assert (res.method, "GET");
%! assert (res.url, ...
%!         "https://api.paymos.io/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");
%! assert (res.auth, ...
%!         "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
%!
%! res_all = paymos_list_invoices (client, struct (), 1700000000);
%! assert (res_all.url, "https://api.paymos.io/v1/invoices");
