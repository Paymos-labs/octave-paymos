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
## @deftypefn {} {@var{currencies} =} paymos_fiat_currencies ()
## Return the 45 ISO 4217 fiat currencies supported by Paymos invoice pricing
## and their exact minor-unit decimal precision.
##
## Returns a 1-by-45 struct array with fields @code{code} and
## @code{minor_units}:
## @itemize
## @item 0 decimals (4): @code{JPY}, @code{KRW}, @code{VND}, @code{CLP}
## @item 3 decimals (2): @code{BHD}, @code{KWD}
## @item 2 decimals (39): all remaining supported ISO 4217 currencies
## @end itemize
##
## @seealso{paymos_assets, paymos_networks}
## @end deftypefn

function currencies = paymos_fiat_currencies ()

  if (nargin ~= 0)
    print_usage ();
  endif

  currencies = struct ( ...
    "code", { ...
      "JPY", "KRW", "VND", "CLP", ...
      "BHD", "KWD", ...
      "USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD", ...
      "PLN", "CZK", "DKK", "SEK", "NOK", "HUF", ...
      "RUB", "UAH", "GEL", ...
      "CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD", ...
      "BRL", "MXN", "ARS", ...
      "TRY", "AED", "ILS", "NGN", "ZAR", ...
      "BDT", "BMD", "LKR", "MMK", "SAR", "TWD" ...
    }, ...
    "minor_units", { ...
      0, 0, 0, 0, ...
      3, 3, ...
      2, 2, 2, 2, 2, 2, 2, ...
      2, 2, 2, 2, 2, 2, ...
      2, 2, 2, ...
      2, 2, 2, 2, 2, 2, 2, 2, 2, ...
      2, 2, 2, ...
      2, 2, 2, 2, 2, ...
      2, 2, 2, 2, 2, 2 ...
    });

endfunction


%!test
%! cur = paymos_fiat_currencies ();
%! assert (numel (cur), 45);
%! codes = {cur.code};
%! units = [cur.minor_units];
%! assert (numel (unique (codes)), 45);
%! assert (sort (codes(units == 0)), {"CLP", "JPY", "KRW", "VND"});
%! assert (sort (codes(units == 3)), {"BHD", "KWD"});
%! assert (sum (units == 2), 39);
%! for i = 1:numel (codes)
%!   b = double (uint8 (codes{i}));
%!   assert (numel (b), 3);
%!   assert (all (b >= 65 & b <= 90));
%! endfor
