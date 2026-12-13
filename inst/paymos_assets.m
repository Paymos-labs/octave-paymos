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
## @deftypefn {} {@var{assets} =} paymos_assets ()
## Return the 5 crypto assets supported by Paymos.
##
## Returns a 1-by-5 struct array with fields @code{symbol}, @code{name},
## @code{kind}, and @code{decimals}:
## @itemize
## @item 4 stablecoins: @code{USDT}, @code{USDC}, @code{USD1}, @code{DAI}
##       (2 invoice decimal places)
## @item 1 gold-backed asset: @code{XAUT} (6 invoice decimal places)
## @end itemize
##
## @seealso{paymos_networks, paymos_fiat_currencies}
## @end deftypefn

function assets = paymos_assets ()

  if (nargin ~= 0)
    print_usage ();
  endif

  assets = struct ( ...
    "symbol",   {"USDT", "USDC", "USD1", "DAI", "XAUT"}, ...
    "name",     {"Tether USD", "USD Coin", "World Liberty Financial USD", ...
                 "Dai", "Tether Gold"}, ...
    "kind",     {"stablecoin", "stablecoin", "stablecoin", ...
                 "stablecoin", "gold_backed"}, ...
    "decimals", {2, 2, 2, 2, 6});

endfunction


%!test
%! a = paymos_assets ();
%! assert (numel (a), 5);
%! syms = {a.symbol};
%! assert (syms, {"USDT", "USDC", "USD1", "DAI", "XAUT"});
%! kinds = {a.kind};
%! decs = [a.decimals];
%! assert (sum (strcmp (kinds, "stablecoin")), 4);
%! assert (sum (strcmp (kinds, "gold_backed")), 1);
%! assert (decs(1:4), [2, 2, 2, 2]);
%! assert (a(5).symbol, "XAUT");
%! assert (a(5).kind, "gold_backed");
%! assert (a(5).decimals, 6);
