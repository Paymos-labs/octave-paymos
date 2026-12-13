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
## @deftypefn {} {@var{url} =} paymos_checkout_url (@var{invoice_id})
## Build the canonical Paymos Hosted Checkout URL for @var{invoice_id}.
##
## Validates @var{invoice_id} strictly against @code{^[A-Za-z0-9_-]@{1,128@}$}
## and returns @code{https://checkout.paymos.io/invoice/@{invoice_id@}}.
##
## @seealso{paymos_create_invoice, paymos_get_invoice}
## @end deftypefn

function url = paymos_checkout_url (invoice_id)

  if (nargin ~= 1)
    print_usage ();
  endif

  if (~ ischar (invoice_id) || isempty (invoice_id) || ~ isrow (invoice_id))
    error ("paymos_checkout_url: invoice_id must be a non-empty single-row string");
  endif

  b = double (uint8 (invoice_id));
  if (numel (b) < 1 || numel (b) > 128)
    error ("paymos_checkout_url: invoice_id length must be between 1 and 128 characters");
  endif

  valid_chars = ...
    (b >= 65 & b <= 90) | ...
    (b >= 97 & b <= 122) | ...
    (b >= 48 & b <= 57) | ...
    (b == 95) | (b == 45);
  if (~ all (valid_chars))
    error ("paymos_checkout_url: invoice_id must match ^[A-Za-z0-9_-]{1,128}$");
  endif

  url = ["https://checkout.paymos.io/invoice/", invoice_id];

endfunction


%!test
%! assert (paymos_checkout_url ("inv_74BPZFhr9qy9Uz2fbRkdJX"), ...
%!         "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX");
%! assert (paymos_checkout_url ("inv-123_ABC"), ...
%!         "https://checkout.paymos.io/invoice/inv-123_ABC");
%! id128 = repmat ("a", 1, 128);
%! assert (paymos_checkout_url (id128), ...
%!         ["https://checkout.paymos.io/invoice/", id128]);

%!error <invoice_id> paymos_checkout_url ("")
%!error <invoice_id> paymos_checkout_url (repmat ("a", 1, 129))
%!error <invoice_id> paymos_checkout_url ("../etc/passwd")
%!error <invoice_id> paymos_checkout_url ("inv_1/cancel")
%!error <invoice_id> paymos_checkout_url ("inv_1?x=1")
%!error <invoice_id> paymos_checkout_url ("inv_1#frag")
%!error <invoice_id> paymos_checkout_url ("inv 1")
%!error <invoice_id> paymos_checkout_url (["inv_1", char(10)])
%!error <invoice_id> paymos_checkout_url (12345)
