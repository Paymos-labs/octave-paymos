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
## @deftypefn  {} {@var{invoice} =} paymos_get_invoice (@var{client}, @var{invoice_id})
## @deftypefnx {} {@var{invoice} =} paymos_get_invoice (@var{client}, @var{invoice_id}, @var{timestamp})
## Retrieve a single Paymos invoice by identifier via @code{GET /v1/invoices/@{id@}}.
##
## Strictly validates @var{invoice_id} against @code{^[A-Za-z0-9_-]@{1,128@}$}
## before URL interpolation.  Requires a Payment API key (@code{pk_live_*} or
## @code{pk_test_*}).
##
## @seealso{paymos_create_invoice, paymos_list_invoices, paymos_cancel_invoice}
## @end deftypefn

function invoice = paymos_get_invoice (client, invoice_id, timestamp = [])

  if (nargin < 2 || nargin > 3)
    print_usage ();
  endif

  ## Strict identifier validation (reuses canonical invoice_id allowlist)
  paymos_checkout_url (invoice_id);

  invoice = paymos_request (client, "GET", ["/v1/invoices/", invoice_id], ...
                            "", "", timestamp);

endfunction


%!test
%! mock_tr = @(m, u, h, b, o) jsonencode (struct ( ...
%!   "method", m, "url", u, "invoice_id", "inv_74BPZFhr9qy9Uz2fbRkdJX", ...
%!   "status", "paid"));
%! client = paymos_client ("pk_test_key", "sk_test_secret", "transport", mock_tr);
%! inv = paymos_get_invoice (client, "inv_74BPZFhr9qy9Uz2fbRkdJX", 1700000000);
%! assert (inv.method, "GET");
%! assert (inv.url, "https://api.paymos.io/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX");
%! assert (inv.status, "paid");

%!error <invoice_id> paymos_get_invoice (paymos_client ("pk_test_1", "sk_test_1"), "../etc/passwd")
%!error <invoice_id> paymos_get_invoice (paymos_client ("pk_test_1", "sk_test_1"), "")
