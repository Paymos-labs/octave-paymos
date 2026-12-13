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
## @deftypefn  {} {@var{invoice} =} paymos_create_invoice (@var{client}, @var{payload})
## @deftypefnx {} {@var{invoice} =} paymos_create_invoice (@var{client}, @var{payload}, @var{timestamp})
## Create a Paymos payment invoice via @code{POST /v1/invoices}.
##
## Requires a Payment API key (@code{pk_live_*} or @code{pk_test_*}).
## @var{payload} must be a scalar struct containing at minimum:
## @table @code
## @item project_id
## Paymos project identifier (e.g. @code{"prj_1"}).
## @item amount
## Positive decimal string (e.g. @code{"47.00"}).
## @item currency
## Uppercase 3-letter ISO 4217 fiat code or supported crypto asset symbol.
## @item external_order_id
## Merchant idempotency/order identifier.
## @end table
##
## Optional fields such as @code{network}, @code{customer_fee_percent},
## @code{client_id}, and @code{products} are forwarded verbatim in the JSON body.
##
## @seealso{paymos_get_invoice, paymos_list_invoices, paymos_cancel_invoice, paymos_checkout_url}
## @end deftypefn

function invoice = paymos_create_invoice (client, payload, timestamp = [])

  if (nargin < 2 || nargin > 3)
    print_usage ();
  endif

  if (~ isstruct (payload) || ~ isscalar (payload))
    error ("paymos_create_invoice: payload must be a scalar struct");
  endif

  req_fields = {"project_id", "amount", "currency", "external_order_id"};
  for i = 1:numel (req_fields)
    f = req_fields{i};
    if (~ isfield (payload, f))
      error ("paymos_create_invoice: payload is missing required field '%s'", f);
    endif
    v = payload.(f);
    if (~ ischar (v) || isempty (v) || ~ isrow (v))
      error ("paymos_create_invoice: field '%s' must be a non-empty string", f);
    endif
    vb = double (uint8 (v));
    if (any (vb < 32 | vb == 127))
      error ("paymos_create_invoice: field '%s' must not contain control characters", f);
    endif
  endfor

  ## Validate amount is a positive finite decimal string without leading zeros
  amt = payload.amount;
  if (isempty (regexp (amt, '^(0|[1-9][0-9]*)(\.[0-9]+)?$', "once")) || ...
      str2double (amt) <= 0 || ~ isfinite (str2double (amt)))
    error ("paymos_create_invoice: amount must be a positive decimal string");
  endif

  invoice = paymos_request (client, "POST", "/v1/invoices", "", payload, timestamp);

endfunction


%!test
%! mock_tr = @(m, u, h, b, o) jsonencode (struct ( ...
%!   "method", m, "url", u, "sent_body", b, ...
%!   "invoice_id", "inv_prod_1", "status", "awaiting_client", ...
%!   "payment_url", "https://checkout.paymos.io/invoice/inv_prod_1"));
%! client = paymos_client ("pk_test_key", "sk_test_secret", "transport", mock_tr);
%! payload = struct ("project_id", "prj_1", "amount", "47.00", ...
%!                   "currency", "USD", "external_order_id", "order-1");
%! inv = paymos_create_invoice (client, payload, 1700000000);
%! assert (inv.method, "POST");
%! assert (inv.url, "https://api.paymos.io/v1/invoices");
%! assert (inv.invoice_id, "inv_prod_1");
%! decoded = jsondecode (inv.sent_body);
%! assert (decoded.project_id, "prj_1");
%! assert (decoded.amount, "47.00");
%! assert (decoded.currency, "USD");
%! assert (decoded.external_order_id, "order-1");

%!error <missing required field> paymos_create_invoice (paymos_client ("pk_test_1", "sk_test_1"), struct ("amount", "10.00"))
%!error <positive decimal> paymos_create_invoice (paymos_client ("pk_test_1", "sk_test_1"), struct ("project_id", "prj_1", "amount", "-5.00", "currency", "USD", "external_order_id", "ord_1"))
%!error <positive decimal> paymos_create_invoice (paymos_client ("pk_test_1", "sk_test_1"), struct ("project_id", "prj_1", "amount", "0.00", "currency", "USD", "external_order_id", "ord_1"))
