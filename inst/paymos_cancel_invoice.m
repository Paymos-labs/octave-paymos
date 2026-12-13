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
## @deftypefn  {} {@var{invoice} =} paymos_cancel_invoice (@var{client}, @var{invoice_id})
## @deftypefnx {} {@var{invoice} =} paymos_cancel_invoice (@var{client}, @var{invoice_id}, @var{timestamp})
## Cancel an unpaid Paymos invoice via @code{POST /v1/invoices/@{id@}/cancel}.
##
## Sends an empty request body (signing an empty @code{body_hash} per the Paymos
## canonical HMAC-SHA256 contract) and strictly validates @var{invoice_id}
## against @code{^[A-Za-z0-9_-]@{1,128@}$}.  Requires a Payment API key
## (@code{pk_live_*} or @code{pk_test_*}).
##
## @seealso{paymos_create_invoice, paymos_get_invoice, paymos_list_invoices}
## @end deftypefn

function invoice = paymos_cancel_invoice (client, invoice_id, timestamp = [])

  if (nargin < 2 || nargin > 3)
    print_usage ();
  endif

  paymos_checkout_url (invoice_id);

  invoice = paymos_request (client, "POST", ["/v1/invoices/", invoice_id, "/cancel"], ...
                            "", "", timestamp);

endfunction


%!test
%! mock_tr = @(m, u, h, b, o) jsonencode (struct ( ...
%!   "method", m, "url", u, "body", b, "auth", h{1, 2}, "status", "cancelled"));
%! client = paymos_client ("pk_test_key", "sk_test_secret", "transport", mock_tr);
%! inv = paymos_cancel_invoice (client, "inv_74BPZFhr9qy9Uz2fbRkdJX", 1700000000);
%! assert (inv.method, "POST");
%! assert (inv.url, "https://api.paymos.io/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel");
%! assert (inv.body, "");
%! assert (inv.auth, ...
%!         "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
%! assert (inv.status, "cancelled");

%!error <invoice_id> paymos_cancel_invoice (paymos_client ("pk_test_1", "sk_test_1"), "inv/bad")
